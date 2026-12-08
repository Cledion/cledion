//! Pseudonymisation of a test set: email addresses, phone numbers and names (by the rules of
//! [`crate::names`]) become consistent, format-preserving fakes. Each fake is drawn from a keyed
//! hash the caller computes, so the same original gives the same fake wherever it appears under
//! one key, and the fake cannot be linked back without that key. Within one set ([`Fakes`]) two
//! originals get different fakes as far as the pools allow: best effort, so a fake is no unique
//! identifier.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;

use crate::names::{
    is_bare_name_key, is_name_key, is_role_word, is_tool_key, is_tool_object, json_in, names_in,
    person_values_in, PARTICLES,
};
use crate::patterns::{is_format, is_word, EXTENSION_AT_END};
use crate::{find_personal, is_placeholder, Kind, Span};

/// A keyed hash of a tagged original (`email:…`, `domain:…`, `phone:…`, `name:…`).
pub type KeyedHash<'a> = &'a dyn Fn(&str) -> [u8; 32];

/// Generic given names: a name's words but its last draw from here.
const GIVEN_NAMES: [&str; 64] = [
    "Taylor", "Jordan", "Casey", "Riley", "Avery", "Quinn", "Reese", "Rowan", "Hayden", "Cameron",
    "Drew", "Blake", "Logan", "Harper", "Emerson", "Jamie", "Kelly", "Robin", "Morgan", "Alex",
    "Sam", "Charlie", "Frankie", "Jesse", "Kai", "Skyler", "River", "Sage", "Remy", "Ari", "Dana",
    "Devon", "Eden", "Ellis", "Finley", "Gray", "Harley", "Jade", "Jules", "Kerry", "Lee", "Lou",
    "Marley", "Noel", "Oakley", "Pat", "Peyton", "Raven", "Ray", "Shay", "Sidney", "Terry", "Toby",
    "Val", "Wren", "Arden", "Bailey", "Briar", "Carey", "Corey", "Darcy", "Emery", "Hollis",
    "Jody",
];

/// Generic family names, none of them a given name above: the last word of a name draws from
/// here.
const FAMILY_NAMES: [&str; 64] = [
    "Brooks", "Carter", "Mason", "Hunter", "Lane", "Sawyer", "Spencer", "Wesley", "Dale",
    "Kendall", "Marshall", "Russell", "Stanley", "Tyler", "Warren", "Wade", "Hayes", "Morris",
    "Perry", "Sutton", "Parker", "Baker", "Turner", "Walker", "Cooper", "Fisher", "Fletcher",
    "Foster", "Gardner", "Harris", "Hughes", "Jenkins", "Keller", "Lambert", "Lawson", "Mills",
    "Newman", "Norris", "Palmer", "Porter", "Reed", "Rhodes", "Shaw", "Sharp", "Stone", "Talbot",
    "Thorne", "Webb", "Wells", "West", "Wilde", "Wood", "Young", "Archer", "Bishop", "Chandler",
    "Dawson", "Ellison", "Fowler", "Garner", "Holt", "Ingram", "Knight", "Lowe",
];

/// Country codes of two digits (ITU-T E.164); `1` and `7` have one, every other code three.
const TWO_DIGIT_CODES: [&str; 44] = [
    "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46", "47",
    "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63", "64", "65",
    "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
];

/// The most digits a phone number has (ITU-T E.164); a longer span is numbers run together.
const MAX_PHONE_DIGITS: usize = 15;

fn u64_of(bytes: &[u8; 32]) -> u64 {
    let mut first = [0u8; 8];
    first.copy_from_slice(&bytes[..8]);
    u64::from_be_bytes(first)
}

/// `n` lowercase letters drawn from `bytes`.
fn letters(bytes: &[u8; 32], n: usize) -> String {
    (0..n)
        .map(|i| char::from(b'a' + bytes[i % bytes.len()] % 26))
        .collect()
}

/// The `index`th name of `pool` taken `level` at a time, joined by hyphens.
fn joined(pool: &[&str], mut index: u64, level: u32) -> String {
    let n = pool.len() as u64;
    let mut parts = Vec::with_capacity(level as usize);
    for _ in 0..level {
        parts.push(pool[(index % n) as usize]);
        index /= n;
    }
    parts.reverse();
    parts.join("-")
}

/// How a phone number's fake is drawn: the digits kept in front (an international prefix, the
/// country code, a trunk `0`), then a block whose `index`th member fills the rest.
#[derive(Clone, Copy, Debug)]
enum Block {
    /// North America: an area code, then 555-0100 to 555-0199, kept for fiction in every area
    /// code.
    NorthAmerica,
    /// UK, London: 020 7946 0000 to 0999 (Ofcom's numbers for drama).
    London,
    /// UK, mobile: 07700 900000 to 900999 (Ofcom's numbers for drama).
    UkMobile,
    /// Elsewhere, where no range is kept for fiction: the digit count kept, the digits drawn.
    Any(u32),
}

impl Block {
    fn size(self) -> u64 {
        match self {
            Block::NorthAmerica => 8 * 9 * 10 * 100,
            Block::London | Block::UkMobile => 1000,
            Block::Any(free) => 10u64.pow(free),
        }
    }

    /// The digits of the `index`th member, or none where it is no usable number (an area code
    /// of the form N11).
    fn member(self, index: u64) -> Option<String> {
        match self {
            Block::NorthAmerica => {
                let (area, line) = (index / 100, index % 100);
                let (a, b, c) = (2 + area / 90, area / 10 % 9, area % 10);
                (b != 1 || c != 1).then(|| format!("{a}{b}{c}55501{line:02}"))
            }
            Block::London => Some(format!("2079460{index:03}")),
            Block::UkMobile => Some(format!("7700900{index:03}")),
            Block::Any(free) => Some(format!("{index:0width$}", width = free as usize)),
        }
    }
}

fn country_code_len(digits: &str) -> usize {
    let len = if digits.starts_with('1') || digits.starts_with('7') {
        1
    } else if TWO_DIGIT_CODES.iter().any(|c| digits.starts_with(c)) {
        2
    } else {
        3
    };
    len.min(digits.len())
}

/// How many leading digits of `number` stay, and the block the rest is drawn from.
fn phone_plan(number: &str, digits: &str) -> (usize, Block) {
    let written = number.trim_start();
    let plus = written.starts_with('+');
    let any = |kept: usize| (kept, Block::Any((digits.len() - kept) as u32));
    if plus || written.starts_with("00") {
        let prefix = if plus { 0 } else { 2 };
        let code = &digits[prefix..prefix + country_code_len(&digits[prefix..])];
        let mut kept = prefix + code.len();
        if code != "1" && digits[kept..].starts_with('0') {
            kept += 1;
        }
        let national = &digits[kept..];
        return match code {
            "1" if national.len() == 10 => (kept, Block::NorthAmerica),
            "44" if national.len() == 10 && national.starts_with("20") => (kept, Block::London),
            "44" if national.len() == 10 && national.starts_with('7') => (kept, Block::UkMobile),
            _ => any(kept),
        };
    }
    let first_ok = |d: &str| d.starts_with(|c: char| ('2'..='9').contains(&c));
    match digits.len() {
        10 if first_ok(digits) => (0, Block::NorthAmerica),
        11 if digits.starts_with('1') && first_ok(&digits[1..]) => (1, Block::NorthAmerica),
        _ => any(digits.len().min(1)),
    }
}

/// `layout` with its digits replaced, in order, by those of `digits`.
fn render(layout: &str, digits: &str) -> String {
    let mut fake = digits.chars();
    layout
        .chars()
        .map(|c| {
            if c.is_ascii_digit() {
                fake.next().unwrap_or(c)
            } else {
                c
            }
        })
        .collect()
}

/// Every original's fake within one test set. A fake is drawn from the keyed hash; when another
/// original already holds it, or it is the original itself, the next one in a fixed order is
/// taken, and the same originals in the same order always get the same fakes. Two originals get
/// different fakes as far as the pools allow (26 initials, a range's size): best effort, so a
/// fake is no unique identifier.
pub struct Fakes<'h> {
    hash: KeyedHash<'h>,
    words: HashMap<String, String>,
    initials: HashMap<String, char>,
    emails: HashMap<String, String>,
    domains: HashMap<String, String>,
    phones: HashMap<String, String>,
    taken: HashSet<String>,
}

impl<'h> Fakes<'h> {
    pub fn new(hash: KeyedHash<'h>) -> Self {
        Fakes {
            hash,
            words: HashMap::new(),
            initials: HashMap::new(),
            emails: HashMap::new(),
            domains: HashMap::new(),
            phones: HashMap::new(),
            taken: HashSet::new(),
        }
    }

    fn digest(&self, tagged: &str) -> [u8; 32] {
        (self.hash)(tagged)
    }

    /// The fake of a name's word (lowercase key): a given name, or a family name when the word
    /// ends a name; past the pool's size, its names joined two, three … at a time.
    fn word(&mut self, original: &str, family: bool) -> String {
        let key = original.to_lowercase();
        if let Some(fake) = self.words.get(&key) {
            return fake.clone();
        }
        let pool: &[&str] = if family { &FAMILY_NAMES } else { &GIVEN_NAMES };
        let start = u64_of(&self.digest(&format!("name:{key}")));
        let mut level = 1;
        let fake = 'drawn: loop {
            let size = (pool.len() as u64).pow(level);
            for k in 0..size {
                let candidate = joined(pool, (start % size + k) % size, level);
                let lower = candidate.to_lowercase();
                if lower != key && self.taken.insert(format!("word:{lower}")) {
                    break 'drawn candidate;
                }
            }
            level += 1;
        };
        self.words.insert(key, fake.clone());
        fake
    }

    /// The fake of an initial: another capital letter.
    fn initial(&mut self, letter: char) -> char {
        let key = letter.to_lowercase().to_string();
        if let Some(&fake) = self.initials.get(&key) {
            return fake;
        }
        let start = u64_of(&self.digest(&format!("initial:{key}")));
        let letter_at = |k: u64| char::from(b'A' + ((start % 26 + k) % 26) as u8);
        let other = |c: &char| c.to_lowercase().to_string() != key;
        let fake = (0..26)
            .map(letter_at)
            .filter(other)
            .find(|c| self.taken.insert(format!("initial:{c}")))
            .or_else(|| (0..26).map(letter_at).find(other))
            .unwrap_or('X');
        self.initials.insert(key, fake);
        fake
    }

    /// A name's word faked in its case; an inner particle never comes here ([`is_inner_particle`]).
    fn name_word(&mut self, word: &str, family: bool) -> String {
        let letters: Vec<char> = word.chars().filter(|c| c.is_alphabetic()).collect();
        if let [only] = letters[..] {
            let fake = self.initial(only);
            return if only.is_lowercase() {
                fake.to_lowercase().collect()
            } else {
                fake.to_string()
            };
        }
        let fake = self.word(word, family);
        if letters.iter().all(|c| c.is_uppercase()) {
            fake.to_uppercase()
        } else if letters.first().is_some_and(|c| c.is_lowercase()) {
            fake.to_lowercase()
        } else {
            fake
        }
    }

    /// A domain's fake first label, under `example` (RFC 2606).
    fn domain(&mut self, domain: &str) -> String {
        if let Some(label) = self.domains.get(domain) {
            return label.clone();
        }
        let length = domain
            .split('.')
            .next()
            .unwrap_or_default()
            .chars()
            .count()
            .clamp(1, 63);
        let mut k = 0usize;
        let label = loop {
            let tag = match k {
                0 => format!("domain:{domain}"),
                _ => format!("domain:{domain}:{k}"),
            };
            let candidate = letters(&self.digest(&tag), length + k / 64);
            if self.taken.insert(format!("domain:{candidate}")) {
                break candidate;
            }
            k += 1;
        };
        self.domains.insert(domain.to_string(), label.clone());
        label
    }

    /// `local@domain.tld` kept: the local part keeps its length and the domain's first label its
    /// length, under `example`. Every address of one domain gets the same fake domain. An
    /// address written with `%40` keeps it.
    fn email(&mut self, written: &str) -> String {
        let encoded = !written.contains('@');
        let address = written
            .chars()
            .filter(|&c| !is_format(c))
            .collect::<String>()
            .to_lowercase()
            .replacen("%40", "@", 1);
        let fake = match self.emails.get(&address) {
            Some(fake) => fake.clone(),
            None => {
                let (local, domain) = address.rsplit_once('@').unwrap_or((address.as_str(), ""));
                let length = local.chars().count().clamp(1, 64);
                let label = self.domain(domain);
                let mut k = 0usize;
                let fake = loop {
                    let tag = match k {
                        0 => format!("email:{address}"),
                        _ => format!("email:{address}:{k}"),
                    };
                    let local = letters(&self.digest(&tag), length + k / 64);
                    let candidate = format!("{local}@{label}.example");
                    if self.taken.insert(format!("email:{candidate}")) {
                        break candidate;
                    }
                    k += 1;
                };
                self.emails.insert(address.clone(), fake.clone());
                fake
            }
        };
        if encoded {
            fake.replacen('@', "%40", 1)
        } else {
            fake
        }
    }

    /// The digit count and every separator kept, and the country code, an international prefix
    /// and a trunk `0`; the rest drawn from a range kept for fiction where the country has one
    /// ([`Block`]). An extension keeps its digit count.
    fn phone(&mut self, written: &str) -> String {
        let cut = EXTENSION_AT_END
            .find(written)
            .map_or(written.len(), |m| m.start());
        let (number, extension) = written.split_at(cut);
        let digits: String = number.chars().filter(char::is_ascii_digit).collect();
        let (kept, block) = phone_plan(number, &digits);
        let identity = format!("{block:?}:{kept}:{digits}");
        let fake = match self.phones.get(&identity) {
            Some(fake) => fake.clone(),
            None => {
                let fake = if digits.len() > MAX_PHONE_DIGITS {
                    self.run_of_digits(&digits)
                } else {
                    self.draw_phone(&digits, kept, block)
                };
                self.phones.insert(identity, fake.clone());
                fake
            }
        };
        let bytes = self.digest(&format!("extension:{digits}:{extension}"));
        let extension_digits: String = (0..extension.chars().filter(char::is_ascii_digit).count())
            .map(|i| char::from(b'0' + bytes[i % bytes.len()] % 10))
            .collect();
        render(number, &fake) + &render(extension, &extension_digits)
    }

    /// More digits than a phone number has: each digit drawn from the keyed hash, the count kept,
    /// as no block that large is counted ([`Block::size`]).
    fn run_of_digits(&self, digits: &str) -> String {
        let mut fake = String::with_capacity(digits.len());
        for (chunk, part) in digits.as_bytes().chunks(32).enumerate() {
            let bytes = self.digest(&format!("phone:{digits}:{chunk}"));
            fake.extend(
                bytes[..part.len()]
                    .iter()
                    .map(|b| char::from(b'0' + b % 10)),
            );
        }
        if fake == digits {
            fake = digits
                .bytes()
                .map(|b| char::from(b'0' + (b - b'0' + 1) % 10))
                .collect();
        }
        fake
    }

    fn draw_phone(&mut self, digits: &str, kept: usize, block: Block) -> String {
        let size = block.size();
        let start = u64_of(&self.digest(&format!("phone:{digits}"))) % size;
        let mut fallback = None;
        for k in 0..size {
            let Some(member) = block.member((start + k) % size) else {
                continue;
            };
            let candidate = format!("{}{member}", &digits[..kept]);
            if candidate == digits {
                continue;
            }
            fallback.get_or_insert_with(|| candidate.clone());
            if self.taken.insert(format!("phone:{candidate}")) {
                return candidate;
            }
        }
        fallback.unwrap_or_else(|| digits.to_string())
    }

    /// A value under a person key, replaced whole: its email addresses and phone numbers, and
    /// every word of letters, its punctuation and case kept.
    fn value(&mut self, text: &str, replaced: &mut usize) -> String {
        let personal = find_personal(text);
        let words: Vec<(usize, usize)> = runs(text)
            .into_iter()
            .filter(|&run| !in_placeholder(text, run))
            .flat_map(|run| letter_words(text, run))
            .filter(|&(s, e)| personal.iter().all(|p| e <= p.start || p.end <= s))
            .collect();
        let mut spans: Vec<(usize, usize, Part)> = personal
            .iter()
            .filter_map(|p| Some((p.start, p.end, Part::of(p.kind)?)))
            .collect();
        let last = words.len().saturating_sub(1);
        spans.extend(
            words
                .into_iter()
                .enumerate()
                .filter(|&(i, (s, e))| !is_inner_particle(&text[s..e], i, last))
                .map(|(i, (s, e))| (s, e, Part::Word(i == last && last > 0))),
        );
        self.rewrite(text, spans, replaced)
    }

    /// `text` with each span replaced by its fake.
    fn rewrite(
        &mut self,
        text: &str,
        mut spans: Vec<(usize, usize, Part)>,
        replaced: &mut usize,
    ) -> String {
        if spans.is_empty() {
            return text.to_string();
        }
        spans.sort_by_key(|&(start, _, _)| start);
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (start, end, part) in spans {
            out.push_str(&text[cursor..start]);
            let original = &text[start..end];
            match part {
                Part::Email => out.push_str(&self.email(original)),
                Part::Phone => out.push_str(&self.phone(original)),
                Part::Word(family) => out.push_str(&self.name_word(original, family)),
                Part::Whole => {
                    out.push_str(&self.value(original, replaced));
                    cursor = end;
                    continue;
                }
            }
            *replaced += 1;
            cursor = end;
        }
        out.push_str(&text[cursor..]);
        out
    }
}

#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
enum Part {
    Email,
    Phone,
    /// A word of a name; true when it ends the name.
    Word(bool),
    /// A value under a person key, replaced whole.
    Whole,
}

impl Part {
    fn of(kind: Kind) -> Option<Part> {
        match kind {
            Kind::Email => Some(Part::Email),
            Kind::Phone => Some(Part::Phone),
            _ => None,
        }
    }
}

/// Whether `word`, the `index`th of words `0..=last`, is a particle between name words (it stays).
fn is_inner_particle(word: &str, index: usize, last: usize) -> bool {
    0 < index && index < last && PARTICLES.contains(&word)
}

/// Whether a gap is whitespace across a line break, the escapes `\n` and `\r` read as breaks.
fn across_lines(gap: &str) -> bool {
    let read = gap.replace(r"\n", "\n").replace(r"\r", "\r");
    read.contains(['\n', '\r']) && read.chars().all(char::is_whitespace)
}

/// The runs of word characters in `text` (letters, digits, `_`, and apostrophes inside), as
/// byte ranges. A backslash escape (`\n`, `\u00e9`) parts them, as in a JSON text held as text.
fn runs(text: &str) -> Vec<(usize, usize)> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let next_is = |i: usize, f: fn(char) -> bool| chars.get(i).is_some_and(|&(_, c)| f(c));
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        let apostrophe = matches!(c, '\'' | '’') && start.is_some() && next_is(i + 1, is_word);
        if is_word(c) || apostrophe {
            start.get_or_insert(at);
            i += 1;
            continue;
        }
        if let Some(s) = start.take() {
            out.push((s, at));
        }
        i += if c != '\\' {
            1
        } else if next_is(i + 1, |c| c == 'u')
            && (2..6).all(|j| next_is(i + j, |c| c.is_ascii_hexdigit()))
        {
            6
        } else {
            2
        };
    }
    if let Some(s) = start {
        out.push((s, text.len()));
    }
    out
}

/// The words of letters inside a run (apostrophes between letters kept), each without a
/// possessive `'s`.
fn letter_words(text: &str, (start, end): (usize, usize)) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut word: Option<usize> = None;
    let run: Vec<(usize, char)> = text[start..end].char_indices().collect();
    for (i, &(at, c)) in run.iter().enumerate() {
        let inside = matches!(c, '\'' | '’')
            && word.is_some()
            && run.get(i + 1).is_some_and(|&(_, n)| n.is_alphabetic());
        if c.is_alphabetic() || inside {
            word.get_or_insert(start + at);
        } else if let Some(s) = word.take() {
            out.push(without_possessive(text, (s, start + at)));
        }
    }
    if let Some(s) = word {
        out.push(without_possessive(text, (s, end)));
    }
    out
}

fn without_possessive(text: &str, (start, end): (usize, usize)) -> (usize, usize) {
    let word = &text[start..end];
    for suffix in ["'s", "’s"] {
        if let Some(base) = word.strip_suffix(suffix) {
            if base.chars().filter(|c| c.is_alphabetic()).count() >= 2 {
                return (start, start + base.len());
            }
        }
    }
    (start, end)
}

/// True when the run is the word inside a placeholder such as `[TOKEN]`.
fn in_placeholder(text: &str, (start, end): (usize, usize)) -> bool {
    start > 0
        && text[..start].ends_with('[')
        && text[end..].starts_with(']')
        && is_placeholder(&text[start - 1..end + 1])
}

/// What one case's found names make replaceable anywhere in the case.
#[derive(Default)]
struct Found {
    /// Names of two words or more, lowercase, longest first: replaced in any case, with spaces,
    /// a line break (indented or not) or punctuation between their words.
    names: Vec<Vec<String>>,
    /// Words of two letters or more, lowercase, whatever their spelling where found: replaced
    /// alone where capitalised or in capitals.
    words: HashSet<String>,
    /// Initials, lowercase: replaced where written as a capital and a dot.
    initials: HashSet<String>,
}

impl Found {
    fn of(found: &[String], fakes: &mut Fakes<'_>) -> Found {
        let mut out = Found::default();
        for text in found {
            let personal = find_personal(text);
            let words: Vec<(usize, usize)> = runs(text)
                .into_iter()
                .flat_map(|run| letter_words(text, run))
                .filter(|&(s, e)| personal.iter().all(|p| e <= p.start || p.end <= s))
                .collect();
            let last = words.len().saturating_sub(1);
            for (i, &(s, e)) in words.iter().enumerate() {
                let word = &text[s..e];
                let letters = word.chars().filter(|c| c.is_alphabetic()).count();
                let capital = word.chars().next().is_some_and(char::is_uppercase);
                let lower = word.to_lowercase();
                if letters == 1 && capital && text[e..].starts_with('.') {
                    out.initials.insert(lower);
                } else if letters >= 2 && !PARTICLES.contains(&word) {
                    // a particle alone is no evidence of a name; `value` still replaces a whole one
                    fakes.word(word, i == last && last > 0);
                    out.words.insert(lower);
                }
            }
            if words.len() >= 2 {
                let name: Vec<String> = words
                    .iter()
                    .map(|&(s, e)| text[s..e].to_lowercase())
                    .collect();
                if !out.names.contains(&name) {
                    out.names.push(name);
                }
            }
        }
        out.names
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        out
    }

    /// The words of `text` to replace as found names, as byte ranges with whether each ends a
    /// name. A word in two matches takes the first match's flag, harmlessly: the flag only picks
    /// the pool for a word not yet drawn, and [`Found::of`] has drawn every found word but a
    /// particle.
    fn spans_in(&self, text: &str) -> Vec<(usize, usize, bool)> {
        let runs = runs(text);
        let words: Vec<Option<(usize, usize)>> = runs
            .iter()
            .map(|&(s, e)| {
                let clean = text[s..e]
                    .chars()
                    .all(|c| c.is_alphabetic() || matches!(c, '\'' | '’'));
                (clean && !in_placeholder(text, (s, e))).then(|| without_possessive(text, (s, e)))
            })
            .collect();
        let lower = |i: usize| words[i].map(|(s, e)| text[s..e].to_lowercase());
        let mut hits: Vec<Option<bool>> = vec![None; runs.len()];
        // every found name's match is tried, overlapping ones too ("Jane Roe" and "Roe Smith" in
        // "jane roe smith"): a word in any match is replaced
        let mut matched_until = 0;
        for i in 0..runs.len() {
            let matched = self.names.iter().filter(|name| {
                i + name.len() <= runs.len()
                    && name
                        .iter()
                        .enumerate()
                        .all(|(j, w)| lower(i + j).as_deref() == Some(w.as_str()))
                    && (1..name.len()).all(|j| {
                        let gap = &text[runs[i + j - 1].1..runs[i + j].0];
                        across_lines(gap) || (gap.chars().count() <= 6 && !gap.contains(['[', ']']))
                    })
            });
            for name in matched {
                matched_until = matched_until.max(i + name.len());
                let last = name.len() - 1;
                for j in 0..name.len() {
                    let particle =
                        words[i + j].is_some_and(|(s, e)| is_inner_particle(&text[s..e], j, last));
                    if !particle {
                        hits[i + j].get_or_insert(j == last);
                    }
                }
            }
            if i < matched_until {
                continue;
            }
            if let (Some((s, e)), Some(key)) = (words[i], lower(i)) {
                let word = &text[s..e];
                let letters = word.chars().filter(|c| c.is_alphabetic()).count();
                let capital = word.chars().next().is_some_and(char::is_uppercase);
                let alone = capital
                    && ((letters >= 2 && self.words.contains(&key))
                        || (letters == 1
                            && text[e..].starts_with('.')
                            && self.initials.contains(&key)));
                if alone {
                    hits[i] = Some(false);
                }
            }
        }
        hits.into_iter()
            .zip(words)
            .filter_map(|(hit, word)| Some((word?.0, word?.1, hit?)))
            .collect()
    }
}

/// Replaces every email address, phone number and name in one case (its input, its tools and
/// its reference answer) with its fake from `fakes`, in strings and keys alike. Names found in
/// any part are replaced in every part. Returns how many values were replaced.
pub fn pseudonymise_case(
    input: &mut Value,
    tools: &mut Value,
    reference: &mut Value,
    fakes: &mut Fakes<'_>,
) -> usize {
    let mut found = Vec::new();
    names_in(input, false, &mut found);
    names_in(tools, true, &mut found);
    names_in(reference, false, &mut found);
    let found = Found::of(&found, fakes);
    let mut replaced = 0;
    for (part, tool) in [(input, false), (tools, true), (reference, false)] {
        walk(part, tool, &found, fakes, &mut replaced);
    }
    replaced
}

/// Replaces the fakes in `value`. `tool` marks a tool's definition or call, as in
/// [`names_in`], whose bare `name` names the tool and stays.
fn walk(value: &mut Value, tool: bool, found: &Found, fakes: &mut Fakes<'_>, replaced: &mut usize) {
    match value {
        Value::String(s) => {
            if let Some(mut inner) = json_in(s) {
                let before = inner.clone();
                walk(&mut inner, tool, found, fakes, replaced);
                if inner != before {
                    *s = inner.to_string();
                    return;
                }
            }
            *s = pseudonymise_text(s, found, fakes, replaced);
        }
        Value::Array(items) => {
            for item in items {
                walk(item, tool, found, fakes, replaced);
            }
        }
        Value::Object(map) => {
            let tool = tool || is_tool_object(map);
            let mut members = Vec::with_capacity(map.len());
            for (key, mut item) in std::mem::take(map) {
                let tool_name = tool && is_bare_name_key(&key) && item.is_string();
                if is_name_key(&key) && !is_bare_name_key(&key) {
                    replace_whole(&mut item, found, fakes, replaced);
                } else if !tool_name {
                    walk(&mut item, is_tool_key(&key), found, fakes, replaced);
                }
                let renamed = pseudonymise_text(&key, found, fakes, replaced);
                members.push((key, renamed, item));
            }
            // A key that stays keeps its value; a renamed key that meets one takes a suffix.
            let kept: HashSet<String> = members
                .iter()
                .filter(|(key, renamed, _)| key == renamed)
                .map(|(key, _, _)| key.clone())
                .collect();
            for (key, renamed, item) in members {
                let free =
                    |k: &String| key == renamed || !(kept.contains(k) || map.contains_key(k));
                let name = if free(&renamed) {
                    renamed.clone()
                } else {
                    (2u32..)
                        .map(|n| format!("{renamed} ({n})"))
                        .find(free)
                        .unwrap_or_default()
                };
                map.insert(name, item);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The value of a person key: its texts, alone or in a list, replaced whole.
fn replace_whole(value: &mut Value, found: &Found, fakes: &mut Fakes<'_>, replaced: &mut usize) {
    match value {
        Value::String(s) if is_role_word(s) => {}
        Value::String(s) => *s = fakes.value(s, replaced),
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(s) if is_role_word(s) => {}
                    Value::String(s) => *s = fakes.value(s, replaced),
                    other => walk(other, false, found, fakes, replaced),
                }
            }
        }
        other => walk(other, false, found, fakes, replaced),
    }
}

/// `text` with its email addresses, phone numbers, the values of members written inside it under
/// a person key, and the found names replaced by their fakes.
fn pseudonymise_text(
    text: &str,
    found: &Found,
    fakes: &mut Fakes<'_>,
    replaced: &mut usize,
) -> String {
    let spans = spans_to_replace(text, found);
    fakes.rewrite(text, spans, replaced)
}

/// Whether a span of `spans`, pairwise apart and by start, overlaps `start..end` without lying
/// inside it. Only the first and the last span overlapping it can.
fn straddled(spans: &[Span], start: usize, end: usize) -> bool {
    let first = spans.partition_point(|p| p.end <= start);
    let last = spans.partition_point(|p| p.start < end);
    first < last && (spans[first].start < start || end < spans[last - 1].end)
}

/// The spans of `text` to replace, by start: the person values no personal span straddles, then
/// each personal span and found name's word that overlaps none kept so far. The spans kept are
/// pairwise apart, so only the last one starting before a new span's end can overlap it.
fn spans_to_replace(text: &str, found: &Found) -> Vec<(usize, usize, Part)> {
    let personal = find_personal(text);
    let mut kept: BTreeMap<usize, (usize, Part)> = person_values_in(text)
        .into_iter()
        .filter(|&(s, e)| !straddled(&personal, s, e))
        .map(|(s, e)| (s, (e, Part::Whole)))
        .collect();
    let mut keep = |s: usize, e: usize, part: Part| {
        let free = kept
            .range(..e)
            .next_back()
            .is_none_or(|(_, &(end, _))| end <= s);
        if free {
            kept.insert(s, (e, part));
        }
    };
    for p in &personal {
        if let Some(part) = Part::of(p.kind) {
            keep(p.start, p.end, part);
        }
    }
    for (s, e, last) in found.spans_in(text) {
        keep(s, e, Part::Word(last));
    }
    kept.into_iter()
        .map(|(s, (e, part))| (s, e, part))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Map};

    /// A stand-in for the caller's keyed hash: deterministic, and different for each input.
    fn digest(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut x: u64 = 0xcbf2_9ce4_8422_2325;
        for (i, b) in s.bytes().chain(std::iter::repeat_n(0, 32)).enumerate() {
            x = (x ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            out[i % 32] ^= (x >> 24) as u8;
        }
        out
    }

    fn one(mut input: Value, mut reference: Value) -> (Value, Value) {
        let mut fakes = Fakes::new(&digest);
        pseudonymise_case(&mut input, &mut Value::Null, &mut reference, &mut fakes);
        (input, reference)
    }

    fn all(input: &Value, reference: &Value) -> String {
        input.to_string() + &reference.to_string()
    }

    fn assert_gone(text: &str, planted: &[&str]) {
        for word in planted {
            assert!(!text.contains(word), "{word} left: {text}");
        }
    }

    #[test]
    fn an_email_keeps_its_shape_and_a_phone_its_digits_and_separators() {
        let mut fakes = Fakes::new(&digest);
        let email = fakes.email("jane.roe@example.com");
        let (local, domain) = email.split_once('@').unwrap();
        assert_eq!(local.len(), "jane.roe".len());
        assert_eq!(domain.split('.').collect::<Vec<_>>().len(), 2);
        assert!(domain.ends_with(".example") && domain.len() == "example.example".len());
        assert_eq!(
            fakes.email("John.Doe@Example.com").split('@').nth(1),
            Some(domain),
            "one domain, one fake domain"
        );

        let phone = fakes.phone("+44 20 7946 0123");
        assert_ne!(phone, "+44 20 7946 0123");
        assert!(phone.starts_with("+44"));
        let shape = |p: &str| -> String {
            p.chars()
                .map(|c| if c.is_ascii_digit() { '9' } else { c })
                .collect()
        };
        assert_eq!(shape(&phone), shape("+44 20 7946 0123"));
        assert_eq!(
            fakes.phone("+442079460123").replace(' ', ""),
            phone.replace(' ', ""),
            "the same number, written apart or together"
        );
    }

    #[test]
    fn a_name_keeps_its_word_count_and_capitals() {
        let (input, _) = one(
            json!([
                "Dear Jane Roe,",
                "JANE ROE",
                "Hi Jane,",
                "Mr. J. Roe",
                "Dear Lena von Beispiel,"
            ]),
            Value::Null,
        );
        let fake = input[0]
            .as_str()
            .unwrap()
            .trim_start_matches("Dear ")
            .trim_end_matches(',');
        let (given, family) = fake.split_once(' ').unwrap();
        assert!(
            GIVEN_NAMES.contains(&given) && FAMILY_NAMES.contains(&family),
            "{fake}"
        );
        assert_eq!(input[1], json!(fake.to_uppercase()));
        assert_eq!(input[2], json!(format!("Hi {given},")));
        let initial = input[3].as_str().unwrap();
        assert!(
            initial.starts_with("Mr. ") && initial.ends_with(&format!(". {family}")),
            "{initial}"
        );
        assert!(input[4].as_str().unwrap().contains(" von "));
    }

    #[test]
    fn a_name_found_by_key_is_replaced_in_english_and_german() {
        let (input, reference) = one(
            json!({"messages": [{"role": "user", "content": "Invoice 118"}],
                "contact_name": "Jane Roe", "nachname": "Mustermann"}),
            json!({"customerName": "Jane Roe", "Empfänger": "Erika Beispiel"}),
        );
        assert_gone(
            &all(&input, &reference),
            &["Jane", "Roe", "Mustermann", "Erika", "Beispiel"],
        );
        assert_eq!(input["contact_name"], reference["customerName"]);
    }

    #[test]
    fn a_name_found_by_salutation_or_title_is_replaced_in_english_and_german() {
        let (input, _) = one(
            json!([
                "Dear Jane Roe, the invoice is attached.",
                "Hello John, please check.",
                "Mrs Doe will pay.",
                "Liebe Erika, anbei die Rechnung.",
                "Sehr geehrter Herr Mustermann, danke."
            ]),
            Value::Null,
        );
        let all = input.to_string();
        assert_gone(&all, &["Jane", "Roe", "John", "Doe", "Erika", "Mustermann"]);
        assert!(all.contains("Dear ") && all.contains("Herr ") && all.contains("Mrs "));
    }

    #[test]
    fn a_salutation_or_title_followed_by_a_comma_a_line_break_or_a_no_break_space_finds_the_name() {
        let (input, _) = one(
            json!([
                "Hello, Vera Fiktiva, your order shipped.",
                "Hi, Wim!",
                "Dear\nXena Probandin,\nyour order shipped.",
                "Dear\u{A0}Yara Testfall, your order shipped.",
                "Mr.\u{A0}Probemann called.",
                "Dear Jane\nRoe, the parcel left."
            ]),
            Value::Null,
        );
        assert_gone(
            &input.to_string(),
            &[
                "Vera",
                "Fiktiva",
                "Wim",
                "Xena",
                "Probandin",
                "Yara",
                "Testfall",
                "Probemann",
                "Jane",
                "Roe",
            ],
        );
    }

    #[test]
    fn a_name_found_by_signature_is_replaced_in_english_and_german() {
        let (input, _) = one(
            json!([
                "Please pay by Monday.\n\nKind regards,\nJane Roe",
                "Bitte bis Freitag zahlen.\n\nMit freundlichen Grüßen\nErika Mustermann",
                "Please send it.\n\nThanks in advance,\nFrida Probe",
                "Bitte schicken.\n\nViele Grüße aus Berlin\nGustav Probe"
            ]),
            Value::Null,
        );
        let all = input.to_string();
        assert_gone(
            &all,
            &[
                "Jane",
                "Roe",
                "Erika",
                "Mustermann",
                "Frida",
                "Gustav",
                "Probe",
            ],
        );
        assert!(all.contains("Kind regards,\\n") && all.contains("Grüßen\\n"));
    }

    #[test]
    fn a_signature_inside_a_json_answer_held_as_text_is_replaced() {
        let (_, reference) = one(
            Value::Null,
            json!([
                r#"{"total": 1, "reply": "Your order has shipped.\n\nKind regards,\nPaul Platzhalter"}"#,
                r#"{"antwort": "Das Paket ist unterwegs.\n\nMit freundlichen Grüßen\nKlara Fiktiv"}"#,
                r#"{"recipient": ["Jane Roe"]}"#
            ]),
        );
        assert_gone(
            &reference.to_string(),
            &["Paul", "Platzhalter", "Klara", "Fiktiv", "Jane", "Roe"],
        );
        let text = reference[0].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert!(
            parsed["reply"]
                .as_str()
                .unwrap()
                .contains("Kind regards,\n"),
            "{text}"
        );
    }

    #[test]
    fn a_value_under_a_person_key_is_replaced_whatever_its_shape() {
        let (_, reference) = one(
            Value::Null,
            json!({
                "customer_name": "Roe, Jane",
                "contact_name": "Quirin Testmann (Accounts)",
                "sender": "Rosa  Demo",
                "kunde": "piet probst",
                "note": "{\"client_name\": \"Exempel, Olga\"}",
            }),
        );
        assert_gone(
            &reference.to_string(),
            &[
                "Roe", "Jane", "Quirin", "Testmann", "Rosa", "Demo", "piet", "probst", "Exempel",
                "Olga",
            ],
        );
        let comma = reference["customer_name"].as_str().unwrap();
        let (family, given) = comma.split_once(", ").unwrap();
        assert!(family.starts_with(char::is_uppercase) && given.starts_with(char::is_uppercase));
        assert!(reference["contact_name"].as_str().unwrap().ends_with(')'));
        assert!(reference["sender"].as_str().unwrap().contains("  "));
        let lower = reference["kunde"].as_str().unwrap();
        assert!(
            lower.contains(' ') && lower == lower.to_lowercase(),
            "{lower}"
        );
    }

    #[test]
    fn a_value_under_each_new_key_is_replaced() {
        for key in [
            "customer",
            "contact",
            "contact_person",
            "client",
            "client_name",
            "signer",
            "signatory",
            "signed_by",
            "author",
            "patient",
            "employee",
            "kontakt",
            "kundin",
            "mitarbeiter",
            "unterschrift",
        ] {
            let (_, reference) = one(Value::Null, json!({key: "Nora Fictus"}));
            assert_gone(&reference.to_string(), &["Nora", "Fictus"]);
        }
    }

    #[test]
    fn a_found_name_is_replaced_by_repetition_across_input_and_reference() {
        let (input, reference) = one(
            json!([
                "Dear Jane Roe,",
                "The order of Jane Roe is late.",
                "Mit freundlichen Grüßen\nErika Mustermann"
            ]),
            json!({"customer": "Jane Roe", "signed_by": "Erika Mustermann"}),
        );
        assert_gone(
            &all(&input, &reference),
            &["Jane", "Roe", "Erika", "Mustermann"],
        );
        let fake = reference["customer"].as_str().unwrap();
        assert_eq!(input[1], json!(format!("The order of {fake} is late.")));
        assert!(input[2]
            .as_str()
            .unwrap()
            .ends_with(reference["signed_by"].as_str().unwrap()));
    }

    #[test]
    fn repetition_takes_a_found_names_other_spellings() {
        let (input, reference) = one(
            json!([
                "Dear Jane Roe, the parcel left.",
                "Roe will sign. Jane will pay.",
                "JANE ROE confirmed.",
                "Roe's parcel and Mr Roe's van.",
                "Signed: Jane\nRoe"
            ]),
            json!({"first": "Jane"}),
        );
        assert_gone(&all(&input, &reference), &["Jane", "Roe", "JANE", "ROE"]);
        let fake = input[0].as_str().unwrap().trim_start_matches("Dear ");
        let (given, family) = fake.split_once(", ").unwrap().0.split_once(' ').unwrap();
        assert_eq!(
            input[1],
            json!(format!("{family} will sign. {given} will pay."))
        );
        assert_eq!(
            input[2],
            json!(format!(
                "{} {} confirmed.",
                given.to_uppercase(),
                family.to_uppercase()
            ))
        );
        assert_eq!(
            input[3],
            json!(format!("{family}'s parcel and Mr {family}'s van."))
        );
        assert_eq!(input[4], json!(format!("Signed: {given}\n{family}")));
        assert_eq!(reference["first"], json!(given));
        let (kept, _) = one(json!("Dear Will Roe, we will call."), Value::Null);
        assert!(
            kept.as_str().unwrap().contains(" we will call."),
            "a lowercase word stays"
        );
    }

    #[test]
    fn a_tool_named_like_a_person_stays_and_a_contacts_name_is_found() {
        let input = json!({
            "tools": [{"name": "Search", "description": "Search the web"}],
            "messages": [
                {"role": "user", "content": "Use Search to find order 4."},
                {"role": "assistant", "tool_calls": [
                    {"type": "function", "function": {"name": "Search", "arguments": "{}"}}]}
            ],
            "contact": {"name": "Nora Fictus"}
        });
        let (out, _) = one(input.clone(), Value::Null);
        assert_eq!(out["tools"], input["tools"]);
        assert_eq!(out["messages"], input["messages"]);
        assert_gone(&out.to_string(), &["Nora", "Fictus"]);

        let mut fakes = Fakes::new(&digest);
        let mut tools = json!([{"name": "Hunter", "description": "Hunter finds an invoice"}]);
        let before = tools.clone();
        pseudonymise_case(&mut Value::Null, &mut tools, &mut Value::Null, &mut fakes);
        assert_eq!(tools, before);
    }

    #[test]
    fn a_name_inside_a_json_key_is_replaced() {
        let (input, _) = one(json!({"Dear Jane Roe,": 1, "note": "ok"}), Value::Null);
        assert_gone(&input.to_string(), &["Jane", "Roe"]);
        assert_eq!(input.as_object().unwrap().len(), 2);
    }

    #[test]
    fn a_placeholder_is_never_rewritten() {
        let note = "the [API_KEY], Bearer [TOKEN], mail [EMAIL]";
        let (input, reference) = one(
            json!({"name": "KEY", "contacts": [{"name": "TOKEN"}, {"name": "EMAIL"}], "note": note}),
            json!({"customer_name": "[EMAIL]"}),
        );
        assert_eq!(input["note"], json!(note));
        assert_eq!(reference, json!({"customer_name": "[EMAIL]"}));
        assert_ne!(input["name"], json!("KEY"));
    }

    #[test]
    fn distinct_names_never_share_a_fake_and_no_object_member_is_lost() {
        let given: Vec<String> = (0..41)
            .map(|i| {
                format!(
                    "Name{}x{}",
                    char::from(b'a' + (i % 26) as u8),
                    "q".repeat(i / 26)
                )
            })
            .collect();
        let votes: Map<String, Value> = given
            .iter()
            .enumerate()
            .map(|(i, g)| (g.clone(), json!(i)))
            .collect();
        let (input, reference) = one(json!({"name": given}), json!({"votes": votes}));
        let fakes: HashSet<&str> = input["name"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(fakes.len(), 41);
        let votes = reference["votes"].as_object().unwrap();
        assert_eq!(votes.len(), 41);
        assert!(votes.keys().all(|k| fakes.contains(k.as_str())));

        let (input, _) = one(
            json!({"recipient": ["Ana Baster", "Ana Keberg"], "text": "Dear Ana Baster, please forward to Ana Keberg.", "also": "Dear Mats Platz,"}),
            Value::Null,
        );
        let [a, b] = [&input["recipient"][0], &input["recipient"][1]];
        assert_ne!(a, b);
        let mats = input["also"]
            .as_str()
            .unwrap()
            .trim_start_matches("Dear ")
            .trim_end_matches(',');
        let (m, p) = mats.split_once(' ').unwrap();
        assert_ne!(m, p, "{mats}");
    }

    #[test]
    fn a_fake_never_takes_the_key_of_another_member() {
        let (probe, _) = one(json!({"name": "Jane"}), Value::Null);
        let fake = probe["name"].as_str().unwrap().to_string();
        let (input, _) = one(
            json!({"name": "Jane", "scores": {"Jane": 1, fake.clone(): 2}}),
            Value::Null,
        );
        assert_eq!(input["scores"].as_object().unwrap().len(), 2, "{input}");
    }

    #[test]
    fn the_same_originals_in_the_same_order_get_the_same_fakes() {
        let case = json!({"name": ["Ana Baster", "Ana Keberg"], "mail": "ana.probe@example.com", "phone": "+44 20 7946 0958"});
        assert_eq!(one(case.clone(), Value::Null), one(case, Value::Null));
    }

    #[test]
    fn a_fake_phone_is_drawn_from_a_range_kept_for_fiction() {
        let mut fakes = Fakes::new(&digest);
        let uk = fakes.phone("+44 20 7946 0958");
        assert!(
            uk.starts_with("+44 20 7946 0") && uk.len() == "+44 20 7946 0958".len(),
            "{uk}"
        );
        assert_ne!(uk, "+44 20 7946 0958");
        let us = fakes.phone("(202) 555-0143");
        assert!(
            us.starts_with('(') && us.contains(") 555-01") && us.len() == "(202) 555-0143".len(),
            "{us}"
        );
        let mobile = fakes.phone("+44 7700 900123");
        assert!(mobile.starts_with("+44 7700 900"), "{mobile}");
        let germany = fakes.phone("+49 30 12345678");
        assert!(
            germany.starts_with("+49 ") && germany.len() == "+49 30 12345678".len(),
            "{germany}"
        );
        let national = fakes.phone("202-555-0147");
        assert!(national.contains("-555-01"), "{national}");
        let us_fakes: HashSet<String> = (0..150)
            .map(|i| fakes.phone(&format!("(202) 555-{:04}", 1000 + i)))
            .collect();
        assert_eq!(
            us_fakes.len(),
            150,
            "past one area code's hundred, another area code"
        );
    }

    #[test]
    fn emails_and_phones_are_replaced_alike_in_input_and_reference_and_secrets_stay() {
        let (input, reference) = one(
            json!("Mail jane.roe@example.com or call +44 20 7946 0123. Key [API_KEY]."),
            json!({"email": "jane.roe@example.com", "phone": "+44 20 7946 0123"}),
        );
        let input = input.as_str().unwrap();
        assert!(!input.contains("jane.roe@example.com") && !input.contains("7946 0123"));
        assert!(input.contains(reference["email"].as_str().unwrap()));
        assert!(input.contains(reference["phone"].as_str().unwrap()));
        assert!(input.ends_with("Key [API_KEY]."));
    }

    #[test]
    fn a_case_with_no_personal_data_is_unchanged() {
        let input = json!({"messages": [{"role": "system", "content": "Grade the answer."},
            {"role": "user", "content": "Total 4346.58 EUR, invoice INV-00358."}],
            "tools": [{"name": "lookup_invoice", "description": "Finds an invoice"}]});
        let reference = json!({"pass": true, "score": 5, "reason": "The total matches."});
        let (a, b) = one(input.clone(), reference.clone());
        assert_eq!((a, b), (input, reference));
    }

    /// A keyed hash that always draws the first candidate.
    fn zero(_: &str) -> [u8; 32] {
        [0; 32]
    }

    fn with_zero(mut input: Value) -> Value {
        let mut fakes = Fakes::new(&zero);
        pseudonymise_case(&mut input, &mut Value::Null, &mut Value::Null, &mut fakes);
        input
    }

    #[test]
    fn the_original_is_never_its_own_fake() {
        let input = with_zero(json!({"name": "Taylor"}));
        assert_ne!(input["name"], json!("Taylor"));
        assert!(input["name"]
            .as_str()
            .unwrap()
            .starts_with(char::is_uppercase));
        let mut fakes = Fakes::new(&zero);
        assert_ne!(fakes.initial('A'), 'A');
    }

    #[test]
    fn a_name_found_in_lowercase_is_replaced_where_written_with_a_capital() {
        let (input, _) = one(
            json!({"first_name": "jane", "note": "Jane will pay."}),
            Value::Null,
        );
        assert_gone(&input.to_string(), &["jane", "Jane"]);
        assert!(input["note"].as_str().unwrap().ends_with(" will pay."));
        let (input, _) = one(
            json!({"first_name": "rose", "note": "Rose will bring a rose."}),
            Value::Null,
        );
        let note = input["note"].as_str().unwrap();
        assert!(
            !note.starts_with("Rose") && note.ends_with(" a rose."),
            "{note}"
        );
    }

    #[test]
    fn a_name_behind_json_escapes_in_a_text_is_replaced() {
        let (input, _) = one(
            json!([
                r#"{"name":"\u004a\u0061\u006e\u0065"}"#,
                r#"{"total": 1,  "note": "none"}"#
            ]),
            Value::Null,
        );
        let parsed: Value = serde_json::from_str(input[0].as_str().unwrap()).unwrap();
        let fake = parsed["name"].as_str().unwrap();
        assert_ne!(fake, "Jane");
        assert!(fake.starts_with(char::is_uppercase), "{fake}");
        assert_eq!(
            input[1],
            json!(r#"{"total": 1,  "note": "none"}"#),
            "a text with nothing to replace keeps its spelling"
        );
    }

    #[test]
    fn a_renamed_key_never_takes_an_unchanged_keys_place() {
        let input = with_zero(json!({"name": "Jane", "scores": {"Jane": 1, "Taylor": 2}}));
        let scores = input["scores"].as_object().unwrap();
        assert_eq!(scores.len(), 2, "{input}");
        assert_eq!(scores["Taylor"], json!(2), "{input}");
    }

    #[test]
    fn a_tools_name_stays_when_a_person_has_it_and_its_arguments_are_replaced() {
        let input = json!({
            "tools": [{"name": "Robin", "description": "Robin files the invoice"}],
            "messages": [{"role": "assistant", "tool_calls": [{"type": "function",
                "function": {"name": "Robin", "arguments": "{\"customer\": \"Robin\"}"}}]}],
            "contact": {"name": "Robin"}
        });
        let (out, _) = one(input, Value::Null);
        assert_eq!(out["tools"][0]["name"], json!("Robin"));
        let call = &out["messages"][0]["tool_calls"][0]["function"];
        assert_eq!(call["name"], json!("Robin"));
        assert!(
            !call["arguments"].as_str().unwrap().contains("Robin"),
            "{out}"
        );
        assert!(!out["tools"][0]["description"]
            .as_str()
            .unwrap()
            .contains("Robin"));
        assert_ne!(out["contact"]["name"], json!("Robin"));
    }

    #[test]
    fn a_tool_defined_in_json_text_keeps_its_name() {
        let tool = r#"{"tools": [{"name": "Search", "description": "Search the web"}]}"#;
        let (input, _) = one(
            json!({"content": tool, "note": "Use Search now.", "contact": {"name": "Nora Fictus"}}),
            Value::Null,
        );
        assert_eq!(input["content"], json!(tool));
        assert_eq!(input["note"], json!("Use Search now."));
        assert_gone(&input.to_string(), &["Nora", "Fictus"]);
    }

    #[test]
    fn a_number_in_another_dialling_plan_gets_its_own_fake() {
        let mut fakes = Fakes::new(&digest);
        fakes.phone("+20 7946 0958");
        let national = fakes.phone("207-946-0958");
        assert!(national.contains("-555-01"), "{national}");
        let digits = |p: &str| p.chars().filter(char::is_ascii_digit).collect::<String>();
        assert_eq!(
            digits(&fakes.phone("(207) 946-0958")),
            digits(&national),
            "one number written two ways, one fake"
        );
    }

    #[test]
    fn a_role_word_under_a_person_key_stays() {
        let input = json!({
            "sender": "assistant",
            "author": "user",
            "recipient": ["system", "Tool"],
            "name": "Bot",
            "customer": "model",
            "log": "\"sender\": \"assistant\" replied",
            "contact_name": "Nora Fictus"
        });
        let (out, _) = one(input.clone(), Value::Null);
        for key in ["sender", "author", "recipient", "name", "customer", "log"] {
            assert_eq!(out[key], input[key], "{key}");
        }
        assert_gone(&out.to_string(), &["Nora", "Fictus"]);
    }

    #[test]
    fn an_address_with_a_non_ascii_domain_is_replaced() {
        let (input, reference) = one(
            json!("Mail jane.roe@bücher.example today."),
            json!({"email": "jane.roe@bücher.example"}),
        );
        assert_gone(&all(&input, &reference), &["jane.roe", "bücher"]);
        assert!(input
            .as_str()
            .unwrap()
            .contains(reference["email"].as_str().unwrap()));
    }

    #[test]
    fn a_person_keys_whole_value_that_is_a_particle_is_replaced() {
        let (input, _) = one(
            json!({"surname": "van", "nachname": "von", "note": "{\"last_name\": \"de\"}"}),
            Value::Null,
        );
        assert_ne!(input["surname"], json!("van"), "{input}");
        assert_ne!(input["nachname"], json!("von"), "{input}");
        assert!(
            !input["note"].as_str().unwrap().contains("\"de\""),
            "{input}"
        );
    }

    #[test]
    fn a_particle_between_name_words_stays() {
        let (input, _) = one(
            json!({"full_name": "Lena van Beispiel", "note": "{\"contact_name\": \"Lena van Beispiel\"}"}),
            Value::Null,
        );
        let full = input["full_name"].as_str().unwrap();
        assert!(full.contains(" van "), "{full}");
        assert_gone(&input.to_string(), &["Lena", "Beispiel"]);
        assert!(input["note"].as_str().unwrap().contains(" van "), "{input}");
    }

    #[test]
    fn a_full_name_repeated_across_an_indented_line_break_is_replaced() {
        let (input, _) = one(
            json!(["Dear Jane Roe,", "Signed by jane    \n    roe today."]),
            Value::Null,
        );
        let fake = input[0]
            .as_str()
            .unwrap()
            .trim_start_matches("Dear ")
            .trim_end_matches(',');
        let (given, family) = fake.split_once(' ').unwrap();
        assert_eq!(
            input[1],
            json!(format!(
                "Signed by {}    \n    {} today.",
                given.to_lowercase(),
                family.to_lowercase()
            ))
        );
    }

    #[test]
    fn a_found_name_split_by_punctuation_and_a_long_line_break_stays() {
        for text in [
            "Ask jane.\n      roe today.",
            "Ask jane. The roe was fresh.",
        ] {
            let (input, _) = one(json!(["Dear Jane Roe,", text]), Value::Null);
            assert_eq!(input[1], json!(text));
        }
    }

    #[test]
    fn every_phone_pattern_with_an_invisible_character_beside_a_separator_is_replaced() {
        let numbers = [
            "(202) 555-\u{200B}0147",
            "(202)\u{200B} 555-0147",
            "+1-202-555-\u{200B}0147",
            "+\u{200B}1-202-555-0147",
            "+44\u{200B} 20 7946 0123",
            "030 \u{200B}23125017",
            "(020)\u{200B} 7946 0123",
        ];
        let texts: Vec<String> = numbers.iter().map(|n| format!("Call {n} today.")).collect();
        let (input, reference) = one(json!(texts), json!({ "phones": numbers }));
        assert_gone(&all(&input, &reference), &numbers);
    }

    #[test]
    fn a_joiner_right_after_an_address_or_a_number_does_not_keep_it_from_its_fake() {
        let (input, reference) = one(
            json!([
                "Mail jane.roe@bücher.example\u{200D} today.",
                "Call 202-555-0147\u{200D} today."
            ]),
            json!("Mail jane.roe@example.com\u{200C} now."),
        );
        assert_gone(
            &all(&input, &reference),
            &["jane.roe", "bücher", "202-555-0147"],
        );
    }

    #[test]
    fn an_invisible_character_inside_a_digit_group_is_replaced() {
        let numbers = [
            "202-555-014\u{200B}7",
            "202\u{200B}555\u{200B}0147",
            "(0\u{200B}30) 23125017",
        ];
        let texts: Vec<String> = numbers.iter().map(|n| format!("Call {n} today.")).collect();
        let (input, reference) = one(json!(texts), json!({ "phones": numbers }));
        assert_gone(&all(&input, &reference), &numbers);
    }

    #[test]
    fn numbers_run_together_never_panic_and_none_is_left() {
        let run = "Ticket 0: refs 202-555-0147-202-555-0147-202-555-0147-";
        let tel = "Tel 030 23125017 030 23125018";
        let (input, reference) = one(json!([run, tel]), json!(tel));
        assert_gone(&all(&input, &reference), &["0147", "23125017", "23125018"]);
    }

    #[test]
    fn a_span_with_more_digits_than_a_phone_number_gets_a_fake_of_its_length() {
        let digits = |p: &str| p.chars().filter(char::is_ascii_digit).collect::<String>();
        let shape = |p: &str| -> String {
            p.chars()
                .map(|c| if c.is_ascii_digit() { '9' } else { c })
                .collect()
        };
        let mut fakes = Fakes::new(&digest);
        let forty = "0123456789".repeat(4);
        for written in ["030 23125017 030 23125018", forty.as_str()] {
            let fake = fakes.phone(written);
            assert_eq!(shape(&fake), shape(written), "{fake}");
            assert_ne!(digits(&fake), digits(written), "{fake}");
        }
    }

    #[test]
    fn a_found_name_across_an_escaped_indented_line_break_is_replaced() {
        let (input, _) = one(
            json!(["Dear Jane Roe,", "log: body=jane    \\n    roe end"]),
            Value::Null,
        );
        let fake = input[0]
            .as_str()
            .unwrap()
            .trim_start_matches("Dear ")
            .trim_end_matches(',');
        let (given, family) = fake.split_once(' ').unwrap();
        assert_eq!(
            input[1],
            json!(format!(
                "log: body={}    \\n    {} end",
                given.to_lowercase(),
                family.to_lowercase()
            ))
        );
    }

    #[test]
    fn a_particle_found_as_a_whole_value_is_replaced_there_and_nowhere_else() {
        let (input, _) = one(
            json!({
                "surname": "van",
                "full_name": "Lena van Beispiel",
                "note": "Ask Van today. The van is parked. Lena van Beispiel called."
            }),
            Value::Null,
        );
        assert_ne!(input["surname"], json!("van"), "{input}");
        assert!(
            input["full_name"].as_str().unwrap().contains(" van "),
            "{input}"
        );
        let note = input["note"].as_str().unwrap();
        assert!(
            note.starts_with("Ask Van today. The van is parked. "),
            "{input}"
        );
        assert!(note.contains(" van "), "{input}");
        assert_gone(note, &["Lena", "Beispiel"]);
    }

    #[test]
    fn a_found_name_across_a_carriage_return_is_replaced() {
        for (text, gap) in [
            ("log: jane    \r    roe end", "    \r    "),
            ("log: jane    \\r    roe end", "    \\r    "),
        ] {
            let (input, _) = one(json!(["Dear Jane Roe,", text]), Value::Null);
            let fake = input[0]
                .as_str()
                .unwrap()
                .trim_start_matches("Dear ")
                .trim_end_matches(',');
            let (given, family) = fake.split_once(' ').unwrap();
            assert_eq!(
                input[1],
                json!(format!(
                    "log: {}{gap}{} end",
                    given.to_lowercase(),
                    family.to_lowercase()
                )),
                "{text:?}"
            );
        }
    }

    #[test]
    fn overlapping_found_names_are_both_replaced_whole() {
        let gaps = [
            "\n      ",
            " ",
            "\r\n",
            "\r",
            "\r\n    ",
            "\\n",
            "\\r\\n",
            "\\r",
            "\\n      ",
        ];
        for gap in gaps {
            let text = format!("log: jane{gap}roe smith end");
            let (input, _) = one(
                json!(["Dear Jane Roe,", "Dear Roe Smith,", text]),
                Value::Null,
            );
            let fake = |i: usize| -> Vec<String> {
                input[i]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("Dear ")
                    .trim_end_matches(',')
                    .split(' ')
                    .map(str::to_lowercase)
                    .collect()
            };
            let (first, second) = (fake(0), fake(1));
            assert_eq!(first[1], second[0], "{input}");
            assert_eq!(
                input[2],
                json!(format!(
                    "log: {}{gap}{} {} end",
                    first[0], first[1], second[1]
                )),
                "{gap:?}"
            );
        }
    }

    /// Whether a span of `spans` overlaps `start..end` without lying inside it, checked against
    /// each one: what [`straddled`] answers by lookup.
    fn straddled_by_scan(spans: &[Span], start: usize, end: usize) -> bool {
        !spans
            .iter()
            .all(|p| p.end <= start || end <= p.start || (start <= p.start && p.end <= end))
    }

    /// The spans as `pseudonymise_text` chose them before [`spans_to_replace`]: each one checked
    /// against every span kept.
    fn spans_by_scan(text: &str, found: &Found) -> Vec<(usize, usize, Part)> {
        let personal = find_personal(text);
        let mut spans: Vec<(usize, usize, Part)> = person_values_in(text)
            .into_iter()
            .filter(|&(s, e)| !straddled_by_scan(&personal, s, e))
            .map(|(s, e)| (s, e, Part::Whole))
            .collect();
        let free = |spans: &[(usize, usize, Part)], s: usize, e: usize| {
            spans.iter().all(|&(a, b, _)| e <= a || b <= s)
        };
        for p in &personal {
            if let Some(part) = Part::of(p.kind) {
                if free(&spans, p.start, p.end) {
                    spans.push((p.start, p.end, part));
                }
            }
        }
        for (s, e, last) in found.spans_in(text) {
            if free(&spans, s, e) {
                spans.push((s, e, Part::Word(last)));
            }
        }
        spans.sort_by_key(|&(start, _, _)| start);
        spans
    }

    #[test]
    fn the_spans_to_replace_are_the_ones_the_scan_chose() {
        const PIECES: [&str; 15] = [
            "Jane",
            "jane",
            "Roe",
            "roe",
            "Smith",
            "J.",
            " ",
            "\n",
            ", ",
            "0",
            "202-555-0147",
            "202-\u{200B}555-\u{200B}0147 ",
            "jane.roe@example.com",
            "\"contact\": \"Jane Roe\"",
            "\\\"full_name\\\":\\\"Roe Smith 202-555-0147\\\"",
        ];
        let mut fakes = Fakes::new(&digest);
        let names = ["Jane Roe", "Roe Smith", "J. Roe"].map(str::to_string);
        let found = Found::of(&names, &mut fakes);
        let mut rng = crate::seeded::Seeded(0x5eed_0078);
        let mut texts: Vec<String> = (0..3_000)
            .map(|_| {
                (0..rng.below(24))
                    .map(|_| PIECES[rng.below(PIECES.len())])
                    .collect()
            })
            .collect();
        texts.push("202-\u{200B}555-\u{200B}0147 ".repeat(2_000));
        let mut kept = 0;
        for text in &texts {
            let spans = spans_to_replace(text, &found);
            assert_eq!(spans, spans_by_scan(text, &found), "{text:?}");
            kept += spans.len();
        }
        // many spans are kept, so the two choices are not compared on empty lists
        assert!(kept > 12_000, "{kept}");
    }

    #[test]
    fn the_straddle_lookup_answers_as_the_scan_did() {
        let mut rng = crate::seeded::Seeded(0x5eed_0079);
        let mut straddles = 0;
        for _ in 0..20_000 {
            let mut cuts: Vec<usize> = (0..2 * rng.below(6)).map(|_| rng.below(40)).collect();
            cuts.sort_unstable();
            cuts.dedup();
            let spans: Vec<Span> = cuts
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[start, end]| Span {
                    start,
                    end,
                    kind: Kind::Phone,
                })
                .collect();
            let start = rng.below(40);
            let end = start + 1 + rng.below(12);
            let by_scan = straddled_by_scan(&spans, start, end);
            assert_eq!(
                straddled(&spans, start, end),
                by_scan,
                "{spans:?} {start}..{end}"
            );
            straddles += usize::from(by_scan);
        }
        // both answers are reached often
        assert!((2_000..18_000).contains(&straddles), "{straddles}");
    }

    /// Bound on pseudonymising 1 MB holding 55,188 phone numbers (110,374 phone spans). It takes
    /// 0.4 s in release and 6.6 s in debug on a 4-vCPU machine, 4.1 s and 36 s before
    /// [`spans_to_replace`]; the bound leaves a slower runner room.
    const MANY_SPANS_BOUND_MS: u128 = if cfg!(debug_assertions) {
        20_000
    } else {
        1_500
    };

    /// The FNV-1a digest of that megabyte pseudonymised as it was before
    /// [`spans_to_replace`].
    const MANY_SPANS_OUTPUT_FNV: u64 = 0xe564_7fb4_0032_1ef6;

    #[test]
    fn a_megabyte_of_phone_numbers_is_pseudonymised_within_its_bound() {
        let mut input = Value::String("202-\u{200B}555-\u{200B}0147 ".repeat(55_188));
        let mut fakes = Fakes::new(&digest);
        let started = std::time::Instant::now();
        let replaced =
            pseudonymise_case(&mut input, &mut Value::Null, &mut Value::Null, &mut fakes);
        let took = started.elapsed().as_millis();
        assert_eq!(replaced, 110_374);
        let fnv = input
            .as_str()
            .unwrap()
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
            });
        assert_eq!(fnv, MANY_SPANS_OUTPUT_FNV);
        assert!(
            took <= MANY_SPANS_BOUND_MS,
            "took {took} ms, bound {MANY_SPANS_BOUND_MS} ms"
        );
    }
}
