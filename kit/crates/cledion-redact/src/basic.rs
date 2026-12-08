//! The longest token window of a rejected Basic value that [`is_basic_credential`] accepts, in
//! O(n log n) for n tokens. The Basic pattern has no length bound, so validating each of the
//! O(n²) windows (O(n³) bytes) would let one long base64 blob stall a freeze.
//!
//! A window's bytes are a slice of the decoding of the value from the window's start modulo 4,
//! so each residue is decoded once, and what the validator asks of a window (a decodable length,
//! a colon, no control character) is read off that decoding with "next position" tables.

use crate::patterns::is_basic_credential;
use crate::text::every_window;

/// The base64 value of a standard-alphabet character.
fn sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// For each position, the first position at or after it where `is` holds, else `bytes.len()`.
fn next_where(bytes: &[u8], is: impl Fn(usize) -> bool) -> Vec<usize> {
    let mut next = vec![bytes.len(); bytes.len() + 1];
    for x in (0..bytes.len()).rev() {
        next[x] = if is(x) { x } else { next[x + 1] };
    }
    next
}

/// The decoding of the value from one residue, and the tables a window's checks read.
struct Residue {
    /// Where the decoding starts in the text.
    origin: usize,
    /// Per token end: the decoded length of a window ending there.
    len_at: Vec<usize>,
    /// Per token end: the nearest token end at or before it where a window from this residue
    /// has a decodable length (`None` below the first).
    decodable: Vec<Option<usize>>,
    /// The same, where the window also ends between two UTF-8 characters of the decoding.
    decodable_whole: Vec<Option<usize>>,
    continuation: Vec<bool>,
    hard: Vec<usize>,
    soft: Vec<usize>,
    colon: Vec<usize>,
    not_utf8: Vec<usize>,
    c1: Vec<usize>,
}

#[cfg(test)]
thread_local! {
    /// The residues this thread has built, for a test to read.
    static BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Residue {
    fn new(text: &[u8], tokens: &[(usize, usize)], origin: usize, end: usize) -> Option<Self> {
        #[cfg(test)]
        BUILT.with(|built| built.set(built.get() + 1));
        let sextets: Vec<u8> = text[origin..end]
            .iter()
            .map(|&b| sextet(b))
            .collect::<Option<_>>()?;
        let mut bytes = Vec::with_capacity(sextets.len() / 4 * 3 + 3);
        // a short last group is padded with zero sextets; no window's bytes reach the padding
        for group in sextets.chunks(4) {
            let mut g = [0u8; 4];
            g[..group.len()].copy_from_slice(group);
            bytes.extend([
                g[0] << 2 | g[1] >> 4,
                g[1] << 4 | g[2] >> 2,
                g[2] << 6 | g[3],
            ]);
        }
        let continuation: Vec<bool> = bytes.iter().map(|b| (0x80..=0xbf).contains(b)).collect();
        let char_len = |x: usize| -> Option<usize> {
            let len = match bytes[x] {
                0x00..=0x7f => 1,
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return None,
            };
            let whole = bytes.get(x..x + len)?;
            std::str::from_utf8(whole).ok().map(|_| len)
        };
        let mut covered = vec![false; bytes.len()];
        let mut lead = vec![false; bytes.len()];
        for x in 0..bytes.len() {
            if let Some(len) = char_len(x) {
                lead[x] = true;
                covered[x + 1..x + len].fill(true);
            }
        }
        let not_utf8 = next_where(&bytes, |x| {
            if continuation[x] {
                !covered[x]
            } else {
                !lead[x]
            }
        });
        let c1 = next_where(&bytes, |x| {
            lead[x] && bytes[x] == 0xc2 && (0x80..=0x9f).contains(&bytes[x + 1])
        });
        let hard = next_where(&bytes, |x| bytes[x] < 0x20 || bytes[x] == 0x7f);
        let soft = next_where(&bytes, |x| (0x80..=0x9f).contains(&bytes[x]));
        let colon = next_where(&bytes, |x| bytes[x] == b':');

        let mut len_at = Vec::with_capacity(tokens.len());
        let mut decodable = Vec::with_capacity(tokens.len());
        let mut decodable_whole = Vec::with_capacity(tokens.len());
        let (mut last, mut last_whole) = (None, None);
        for (j, &(_, e)) in tokens.iter().enumerate() {
            let (len, ok, whole) = if e > origin {
                let chars = e - origin;
                let len = chars / 4 * 3 + [0, 0, 1, 2][chars % 4];
                // the base64 engine rejects one character in a group, and bits left over
                let spare = sextets[chars - 1];
                let ok = match chars % 4 {
                    1 => false,
                    2 => spare & 0x0f == 0,
                    3 => spare & 0x03 == 0,
                    _ => true,
                };
                let whole = !(len < bytes.len() && covered[len]);
                (len, ok, whole)
            } else {
                (0, false, false)
            };
            if ok {
                last = Some(j);
                if whole {
                    last_whole = Some(j);
                }
            }
            len_at.push(len);
            decodable.push(last);
            decodable_whole.push(last_whole);
        }
        Some(Self {
            origin,
            len_at,
            decodable,
            decodable_whole,
            continuation,
            hard,
            soft,
            colon,
            not_utf8,
            c1,
        })
    }

    /// The number of token ends whose window from this residue stops at or before byte `at`.
    fn ends_through(&self, at: usize) -> usize {
        self.len_at.partition_point(|&len| len <= at)
    }

    /// The last token, at most `below - 1`, ending the longest window from `start` the
    /// validator accepts.
    fn longest_from(&self, start: usize, below: usize) -> Option<usize> {
        let from = (start - self.origin) / 4 * 3;
        let colon = self.colon[from];
        if colon == self.continuation.len() {
            return None;
        }
        let first = self.ends_through(colon);
        let hard = self.ends_through(self.hard[from]).min(below);
        let best = |upto: usize, table: &[Option<usize>]| {
            upto.checked_sub(1)
                .and_then(|j| table[j])
                .filter(|&j| j >= first)
        };
        // bytes 0x80-0x9f are control characters, unless the bytes are UTF-8 and none of
        // them is part of a C1 control character
        let latin = best(
            hard.min(self.ends_through(self.soft[from])),
            &self.decodable,
        );
        let utf8 = if self.continuation[from] {
            None
        } else {
            let upto = hard
                .min(self.ends_through(self.not_utf8[from]))
                .min(self.ends_through(self.c1[from]));
            best(upto, &self.decodable_whole)
        };
        latin.max(utf8)
    }
}

/// The windows of a value of up to this many tokens are validated one by one, with no tables:
/// three tokens give five windows short of all of them, each one decoding of at most the value,
/// against tables many times the value's size.
const DIRECT_TOKENS: usize = 3;

/// The longest token window of `text` that [`is_basic_credential`] accepts, the leftmost of
/// equal length, the window of every token excluded: what trying every window finds.
pub(crate) fn longest_window(text: &str, tokens: &[(usize, usize)]) -> Option<(usize, usize)> {
    if tokens.len() <= DIRECT_TOKENS {
        return every_window(text, tokens, is_basic_credential);
    }
    let (&(base, _), &(_, end)) = (tokens.first()?, tokens.last()?);
    let mut found: Option<(usize, usize)> = None;
    // one residue at a time, as each holds tables the size of the value
    for origin in base..(base + 4).min(end) {
        let Some(residue) = Residue::new(text.as_bytes(), tokens, origin, end) else {
            return every_window(text, tokens, is_basic_credential);
        };
        for (i, &(start, _)) in tokens.iter().enumerate() {
            if (start - base) % 4 != origin - base {
                continue;
            }
            let below = if i == 0 {
                tokens.len() - 1
            } else {
                tokens.len()
            };
            let Some(j) = residue.longest_from(start, below) else {
                continue;
            };
            let better =
                found.is_none_or(|(fi, fj)| j - i > fj - fi || (j - i == fj - fi && i < fi));
            if better {
                found = Some((i, j));
            }
        }
    }
    let (i, j) = found?;
    let window = (tokens[i].0, tokens[j].1);
    debug_assert!(is_basic_credential(&text[window.0..window.1]));
    Some(window)
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    use super::*;
    use crate::seeded::Seeded;
    use crate::text::tokens;

    /// A value the Basic pattern can match: base64 of bytes picked to hit every check (colons,
    /// control and C1 bytes, valid and broken UTF-8), cut and spliced at random, with `+` and
    /// `/` often inside so it holds many tokens.
    fn value(rng: &mut Seeded) -> String {
        const BYTES: &[u8] = &[
            b':', b':', b'u', b'p', b'w', b'a', b'b', b'c', b' ', 0x00, 0x1f, 0x7f, 0x80, 0x85,
            0x9f, 0xa0, 0xbf, 0xc2, 0xc3, 0xa9, 0xc0, 0xe2, 0x82, 0xac, 0xe0, 0xed, 0xf0, 0x9f,
            0x98, 0xf4, 0xf5, 0xff,
        ];
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for _ in 0..1 + rng.below(3) {
            let raw: Vec<u8> = (0..rng.below(24))
                .map(|_| BYTES[rng.below(BYTES.len())])
                .collect();
            let mut part: Vec<u8> = STANDARD.encode(raw).trim_end_matches('=').into();
            for _ in 0..rng.below(6) {
                if part.is_empty() {
                    break;
                }
                let at = rng.below(part.len());
                part[at] = match rng.below(3) {
                    0 => b'+',
                    1 => b'/',
                    _ => ALPHABET[rng.below(ALPHABET.len())],
                };
            }
            if rng.below(4) == 0 && !part.is_empty() {
                part.truncate(rng.below(part.len()));
            }
            out.push_str(&String::from_utf8_lossy(&part));
            out.push(['+', '/'][rng.below(2)]);
        }
        out
    }

    #[test]
    fn the_basic_search_finds_what_trying_every_window_finds() {
        let mut rng = Seeded(0x5eed_0077);
        let (mut found, mut tabled) = (0, 0);
        for _ in 0..20_000 {
            let text = format!("Basic {}", value(&mut rng));
            let tokens = tokens(&text, 6, text.len());
            BUILT.with(|built| built.set(0));
            let fast = longest_window(&text, &tokens);
            let built = BUILT.with(std::cell::Cell::get);
            assert_eq!(built > 0, tokens.len() > DIRECT_TOKENS, "{text:?}");
            assert_eq!(
                fast,
                every_window(&text, &tokens, is_basic_credential),
                "{text:?}"
            );
            found += usize::from(fast.is_some());
            tabled += usize::from(built > 0);
        }
        // both answers are reached often, and both the direct and the table search
        assert!((1_000..19_000).contains(&found), "{found}");
        assert!((1_000..19_000).contains(&tabled), "{tabled}");
    }

    #[test]
    fn a_long_rejected_value_holding_a_credential_finds_it() {
        let credential = STANDARD.encode("jane.roe:hunter");
        let text = format!("{}/{credential}/{}", "a+".repeat(3_000), "b+".repeat(3_000));
        let tokens = tokens(&text, 0, text.len());
        let (s, e) = longest_window(&text, &tokens).unwrap();
        assert!(text[s..e].contains(&credential), "{s}..{e}");
        assert!(is_basic_credential(&text[s..e]));
    }

    #[test]
    fn a_long_rejected_value_builds_search_tables_only_past_the_direct_tokens() {
        for n in 1..=DIRECT_TOKENS + 1 {
            let text = vec!["a".repeat(1 << 14); n].join("+");
            let tokens = tokens(&text, 0, text.len());
            assert_eq!(tokens.len(), n);
            assert!(!is_basic_credential(&text));
            BUILT.with(|built| built.set(0));
            assert_eq!(longest_window(&text, &tokens), None, "{n} tokens");
            let built = BUILT.with(std::cell::Cell::get);
            assert_eq!(built > 0, n > DIRECT_TOKENS, "{n} tokens built {built}");
        }
    }
}
