//! Cost estimates from `config/models/prices.json`.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

use crate::Usage;

const PRICES_JSON: &str = include_str!("../../../config/models/prices.json");

#[derive(Debug, Deserialize)]
struct PriceTable {
    #[allow(dead_code)]
    as_of: String,
    models: HashMap<String, Price>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Price {
    input_per_mtok_usd: f64,
    output_per_mtok_usd: f64,
    #[serde(default)]
    cache_read_per_mtok_usd: Option<f64>,
    #[serde(default)]
    cache_write_per_mtok_usd: Option<f64>,
    /// On a Mistral name the matching drops a `-YYMM` date from: the dates (`2603`) of the
    /// generation this price is for. A dated id of any other date takes no price from it.
    #[serde(default)]
    generation_dates: Vec<String>,
}

/// Of a call's input, the tokens read from a prompt cache and those written to it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CacheUsage {
    pub read_tokens: u32,
    pub write_tokens: u32,
}

fn table() -> Option<&'static PriceTable> {
    static TABLE: OnceLock<Option<PriceTable>> = OnceLock::new();
    TABLE
        .get_or_init(|| serde_json::from_str(PRICES_JSON).ok())
        .as_ref()
}

/// Estimated USD cost of `usage` on `model`; `None` for unknown and local models.
pub fn estimate_cost_usd(model: &str, usage: Usage) -> Option<f64> {
    estimate_cached_cost_usd(model, usage, CacheUsage::default())
}

/// Estimated USD cost, `usage.input_tokens` being uncached. A missing cache read rate makes it a
/// floor; a missing cache write rate prices the written tokens at the input rate, as a provider
/// with no extra write charge bills them.
pub fn estimate_cached_cost_usd(model: &str, usage: Usage, cache: CacheUsage) -> Option<f64> {
    let price = listed(&table()?.models, model)?;
    let at = |tokens: u32, rate: Option<f64>| f64::from(tokens) * rate.unwrap_or(0.0) / 1_000_000.0;
    Some(
        at(usage.input_tokens, Some(price.input_per_mtok_usd))
            + at(cache.read_tokens, price.cache_read_per_mtok_usd)
            + at(
                cache.write_tokens,
                price
                    .cache_write_per_mtok_usd
                    .or(Some(price.input_per_mtok_usd)),
            )
            + at(usage.output_tokens, Some(price.output_per_mtok_usd)),
    )
}

/// The table's entry for a model id: the id's own, or its price-list name's ([`keyed`]). A
/// dated id takes a price only when it belongs to that price's generation: a Mistral id whose
/// `-YYMM` date the matching drops takes its name's price only when the entry lists that date in
/// its `generation_dates`.
fn listed<'a>(models: &'a HashMap<String, Price>, model: &str) -> Option<&'a Price> {
    if let Some(price) = models.get(model) {
        return Some(price);
    }
    let (key, date) = keyed(model);
    let price = models.get(&key)?;
    match date {
        Some(date) if !price.generation_dates.contains(&date) => None,
        _ => Some(price),
    }
}

/// Whether the price list holds a model id's name: the id itself, or its price-list name
/// (without a cloud's prefix, a version, a date or `-latest`). Its price may still be unknown: a
/// dated id of another generation than the one priced (`mistral-large-2512`) names a model the
/// list knows, at no price.
pub fn listed_name(model: &str) -> bool {
    table().is_some_and(|t| t.models.contains_key(model) || t.models.contains_key(&keyed(model).0))
}

/// About how many tokens `text` is, before a call, as the tokenizers of today's models split it:
/// a run of Latin letters is a token for every six letters (most words are one token), a run of
/// the letters of another alphabet (Cyrillic, Greek and the like) a token for every three (a
/// Russian or Greek word is two or three tokens), each Chinese, Japanese or Korean character a
/// token, each digit a token (several models split numbers into single digits), a run of
/// punctuation a token for every two marks, a run of two or more spaces or tabs a token for every
/// eight, and each line break or other character a token. A single space goes with the word after
/// it. Ollama counted a code prompt of 48,808 characters at 20,473 tokens and a card prompt of
/// 39,676 at 16,477: this gives about 20,500 and 16,500, where characters / 4 gave 12,203 and
/// 9,919.
pub fn approx_tokens(text: &str) -> u32 {
    #[derive(Clone, Copy, PartialEq)]
    enum Run {
        Letters,
        Alphabet,
        Marks,
        Spaces,
        One,
    }
    fn tokens_of(run: Run, len: u64) -> u64 {
        match run {
            Run::Letters => len.div_ceil(6),
            Run::Alphabet => len.div_ceil(3),
            Run::Marks => len.div_ceil(2),
            Run::Spaces if len > 1 => len.div_ceil(8),
            Run::Spaces | Run::One => 0,
        }
    }
    let mut tokens = 0u64;
    let (mut run, mut len) = (Run::One, 0u64);
    for c in text.chars() {
        // Latin letters, accented ones included, then the letters of other alphabets; Chinese,
        // Japanese and Korean characters are a token each.
        let kind = if c.is_ascii_alphabetic() || (c.is_alphabetic() && u32::from(c) < 0x250) {
            Run::Letters
        } else if c.is_alphabetic() && !ideographic(c) {
            Run::Alphabet
        } else if c.is_ascii_punctuation() {
            Run::Marks
        } else if c == ' ' || c == '\t' {
            Run::Spaces
        } else {
            Run::One
        };
        if kind != run {
            tokens += tokens_of(run, len);
            (run, len) = (kind, 0);
        }
        match kind {
            // A digit, a line break or any other character; a carriage return goes with its
            // line break.
            Run::One if c != '\r' => tokens += 1,
            Run::One => {}
            _ => len += 1,
        }
    }
    tokens += tokens_of(run, len);
    u32::try_from(tokens).unwrap_or(u32::MAX)
}

/// Whether `c` is a Chinese character, Japanese kana or Korean hangul: a token each, not a letter
/// of a word.
fn ideographic(c: char) -> bool {
    matches!(
        u32::from(c),
        0x1100..=0x11FF
            | 0x2E80..=0x2FDF
            | 0x3040..=0x30FF
            | 0x3100..=0x31FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA960..=0xA97F
            | 0xAC00..=0xD7FF
            | 0xF900..=0xFAFF
            | 0xFF66..=0xFFDC
            | 0x20000..=0x3FFFF
    )
}

/// The price-list name of a model id, as [`keyed`] makes it.
#[cfg(test)]
fn price_key(model: &str) -> String {
    keyed(model).0
}

/// The price-list name of a model id as traces record it: without a provider path
/// (`publishers/google/models/…`), a Bedrock region or vendor prefix (`eu.anthropic.…`), a
/// Bedrock version (`-v1:0`), a Vertex version (`@001` or `-001`), a release date (`-20261101`
/// or `-2026-11-01`), `-latest`, or Mistral's `-YYMM` date (`-2512`); with the Mistral date it
/// dropped, when it dropped one. An id whose Mistral date is dropped takes the name's price only
/// when the name's entry lists that date as its generation's.
fn keyed(model: &str) -> (String, Option<String>) {
    let mut m = model.trim().to_ascii_lowercase();
    if let Some(last) = m.rsplit('/').next() {
        m = last.to_string();
    }
    if let Some((head, _)) = m.split_once('@') {
        m = head.to_string();
    }
    for region in ["us.", "eu.", "apac.", "global.", "jp.", "au.", "ca."] {
        if let Some(rest) = m.strip_prefix(region) {
            m = rest.to_string();
            break;
        }
    }
    for vendor in [
        "anthropic.",
        "openai.",
        "google.",
        "mistral.",
        "meta.",
        "amazon.",
        "cohere.",
    ] {
        if let Some(rest) = m.strip_prefix(vendor) {
            m = rest.to_string();
            break;
        }
    }
    // -v1:0, -v2
    if let Some(i) = m.rfind("-v") {
        let tail = &m[i + 2..];
        if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit() || c == ':') {
            m.truncate(i);
        }
    }
    // -2026-11-01
    if let Some(tail) = m.get(m.len().saturating_sub(11)..) {
        let dated = tail.len() == 11
            && tail.char_indices().all(|(i, c)| match i {
                0 | 5 | 8 => c == '-',
                _ => c.is_ascii_digit(),
            });
        if dated {
            m.truncate(m.len() - 11);
        }
    }
    // -20261101, and Vertex's stable version -001
    if let Some(i) = m.rfind('-') {
        let tail = &m[i + 1..];
        if (tail.len() == 8 || tail.len() == 3) && tail.chars().all(|c| c.is_ascii_digit()) {
            m.truncate(i);
        }
    }
    // -latest, an alias for the newest version
    if let Some(head) = m.strip_suffix("-latest") {
        m = head.to_string();
    }
    // Mistral's -YYMM date (-2512): only on Mistral's names, where four digits are a date; on
    // another name they may be part of it (gpt-4-0613, deepseek-v4.1-flash-1017).
    let mistral = [
        "mistral-",
        "ministral-",
        "codestral-",
        "magistral-",
        "devstral-",
        "pixtral-",
    ]
    .iter()
    .any(|p| m.starts_with(*p));
    let mut date = None;
    if let Some(i) = m.rfind('-').filter(|_| mistral) {
        let tail = &m[i + 1..];
        let month = tail.get(2..).and_then(|mm| mm.parse::<u8>().ok());
        if tail.len() == 4
            && tail.chars().all(|c| c.is_ascii_digit())
            && month.is_some_and(|mm| (1..=12).contains(&mm))
        {
            date = Some(tail.to_owned());
            m.truncate(i);
        }
    }
    (m, date)
}

#[cfg(test)]
mod price_key_tests {
    use super::*;

    #[test]
    fn cloud_model_ids_find_their_list_price() {
        assert_eq!(
            price_key("eu.anthropic.claude-haiku-5-5-v1:0"),
            "claude-haiku-5-5"
        );
        assert_eq!(
            price_key("anthropic.claude-sonnet-5-5-20261101-v2:0"),
            "claude-sonnet-5-5"
        );
        assert_eq!(
            price_key("projects/p/locations/x/publishers/google/models/gemini-3.8-flash@001"),
            "gemini-3.8-flash"
        );
        assert_eq!(price_key("GPT-5.6-Luna"), "gpt-5.6-luna");
        let usage = Usage {
            input_tokens: 1_000_000,
            output_tokens: 0,
        };
        assert!(estimate_cost_usd("eu.anthropic.claude-haiku-5-5-v1:0", usage).is_some());
        assert!(estimate_cost_usd("qwen3.5:4b", usage).is_none());
    }
}

#[cfg(test)]
mod dated_ids_tests {
    use super::*;

    /// OpenAI's response model carries a dated suffix (`-2026-11-01`) and Vertex's stable
    /// versions a three-digit one (`-001`): both are the listed model.
    #[test]
    fn dated_and_numbered_model_ids_find_their_list_price() {
        assert_eq!(price_key("gpt-5.6-luna-2026-11-01"), "gpt-5.6-luna");
        assert_eq!(price_key("gemini-3.8-flash-001"), "gemini-3.8-flash");
        assert_eq!(price_key("openai/gpt-5.6-luna-2026-11-01"), "gpt-5.6-luna");
        // The snapshot OpenAI answers with, as the response model a trace records.
        assert_eq!(price_key("gpt-5.6-terra-2026-10-01"), "gpt-5.6-terra");
        let usage = Usage {
            input_tokens: 1_000_000,
            output_tokens: 0,
        };
        for id in [
            "gpt-5.6-luna-2026-11-01",
            "gpt-5.6-terra-2026-10-01",
            "gemini-3.8-flash-001",
        ] {
            assert_eq!(
                estimate_cost_usd(id, usage),
                estimate_cost_usd(&price_key(id), usage),
                "{id}"
            );
            assert!(estimate_cost_usd(id, usage).is_some(), "{id}");
        }
        // A number that is part of the name stays.
        assert_eq!(price_key("gpt-5.4-mini"), "gpt-5.4-mini");
        assert_eq!(price_key("claude-opus-4-8"), "claude-opus-4-8");
    }
}

#[cfg(test)]
mod table_tests {
    use super::*;

    #[test]
    fn every_rate_in_the_committed_table_is_a_price() {
        let table: PriceTable = serde_json::from_str(PRICES_JSON).expect("prices.json parses");
        assert!(!table.models.is_empty());
        for (model, p) in &table.models {
            let rates = [
                Some(p.input_per_mtok_usd),
                Some(p.output_per_mtok_usd),
                p.cache_read_per_mtok_usd,
                p.cache_write_per_mtok_usd,
            ];
            for rate in rates.into_iter().flatten() {
                assert!(rate.is_finite() && rate >= 0.0, "{model}: {rate}");
            }
            if let Some(read) = p.cache_read_per_mtok_usd {
                assert!(read <= p.input_per_mtok_usd, "{model}: read {read}");
            }
        }
    }
}

#[cfg(test)]
mod listed_prices_tests {
    use super::*;

    /// A model's rates in the table: input, output, cache read and cache write.
    fn rates(model: &str) -> Option<(f64, f64, Option<f64>, Option<f64>)> {
        table()?.models.get(model).map(|p| {
            (
                p.input_per_mtok_usd,
                p.output_per_mtok_usd,
                p.cache_read_per_mtok_usd,
                p.cache_write_per_mtok_usd,
            )
        })
    }

    /// A model, its input and output rates, and its cache read and write rates.
    type Listed = (&'static str, f64, f64, Option<f64>, Option<f64>);

    /// The prices read from each provider's page on 9 Dec 2026, as decided for the table.
    #[test]
    fn the_prices_read_on_9_dec_2026_are_the_tables() {
        let want: &[Listed] = &[
            ("gpt-4o-mini", 0.15, 0.6, Some(0.075), None),
            ("gpt-5.4-mini", 0.75, 4.5, Some(0.075), None),
            ("mistral-large-4-0", 0.7, 2.1, Some(0.07), None),
            ("mistral-large", 0.7, 2.1, Some(0.07), None),
            ("mistral-small-4-0-26-03", 0.15, 0.6, None, None),
            ("mistral-small", 0.15, 0.6, None, None),
            ("ministral-3-14b-25-12", 0.2, 0.2, None, None),
            ("ministral-14b", 0.2, 0.2, None, None),
            ("ministral-3-8b-25-12", 0.15, 0.15, None, None),
            ("ministral-8b", 0.15, 0.15, None, None),
            ("ministral-3-3b-25-12", 0.1, 0.1, None, None),
            ("ministral-3b", 0.1, 0.1, None, None),
            ("mistral-embed-23-12", 0.1, 0.0, None, None),
            ("mistral-embed", 0.1, 0.0, None, None),
            ("codestral-embed-25-05", 0.15, 0.0, None, None),
            ("codestral-embed", 0.15, 0.0, None, None),
            ("qwen3.8-27b", 0.8, 4.0, None, None),
            ("llama-prompt-guard-2-22m", 0.03, 0.03, None, None),
            ("llama-prompt-guard-2-86m", 0.04, 0.04, None, None),
            ("kimi-k3.1-pro", 2.0, 10.0, Some(0.2), None),
            ("kimi-k3", 3.0, 15.0, Some(0.3), None),
            ("qwen4-max", 1.5, 4.5, Some(0.075), None),
            ("qwen3.7-max", 2.5, 7.5, Some(0.5), None),
            ("qwen3.8-flash", 0.15, 0.47, None, None),
            ("muse-spark-open-816b-a42b", 1.25, 4.25, Some(0.15), None),
            ("minimax-m3.1-flash", 0.15, 0.6, Some(0.015), None),
            ("inkling-2-small", 0.3, 1.0, Some(0.03), None),
            ("command-r-plus-08-2024", 2.5, 10.0, None, None),
            ("gemini-3.1-pro-preview", 2.0, 12.0, Some(0.2), None),
            ("gemini-3.8-flash", 0.75, 3.75, Some(0.075), None),
        ];
        for &(model, input, output, read, write) in want {
            assert_eq!(rates(model), Some((input, output, read, write)), "{model}");
        }
        // Retired, never priced; and the old key no trace ever names.
        for absent in ["claude-3-5-haiku-20241022", "mistral-large-4"] {
            assert_eq!(rates(absent), None, "{absent}");
        }
    }

    /// OpenAI bills a cache write at the input rate, with no extra charge: the tokens its models
    /// write to a cache are priced at their input rate, never at nothing.
    #[test]
    fn a_cache_write_on_openais_models_is_priced_at_the_input_rate() {
        let usage = Usage {
            input_tokens: 0,
            output_tokens: 0,
        };
        let cache = CacheUsage {
            read_tokens: 0,
            write_tokens: 1_000_000,
        };
        for (model, input) in [("gpt-4o-mini", 0.15), ("gpt-5.4-mini", 0.75)] {
            let cost = estimate_cached_cost_usd(model, usage, cache).unwrap();
            assert!((cost - input).abs() < 1e-12, "{model}: {cost}");
        }
    }

    /// A model served by more than one host at different prices has no entry: which host served
    /// a call is not in its model id, so its calls stay unpriced.
    #[test]
    fn a_model_hosts_price_differently_stays_unpriced() {
        let usage = Usage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
        };
        for id in [
            "openai/gpt-oss-120b",
            "gpt-oss-120b",
            "zai-org/GLM-5.3",
            "deepseek-ai/DeepSeek-V4.1-Flash",
        ] {
            assert_eq!(estimate_cost_usd(id, usage), None, "{id}");
        }
    }

    /// Dated snapshots and Mistral's aliases find the listed model.
    #[test]
    fn dated_snapshots_and_mistral_aliases_find_the_listed_model() {
        for (id, key) in [
            ("gpt-4o-mini-2024-07-18", "gpt-4o-mini"),
            ("mistral-small-2603", "mistral-small"),
            ("mistral-small-latest", "mistral-small"),
            ("mistral-large-latest", "mistral-large"),
            ("ministral-14b-2512", "ministral-14b"),
            ("ministral-8b-latest", "ministral-8b"),
            ("mistral-embed-2312", "mistral-embed"),
            ("codestral-embed-2505", "codestral-embed"),
        ] {
            assert_eq!(price_key(id), key, "{id}");
            assert!(
                estimate_cost_usd(
                    id,
                    Usage {
                        input_tokens: 1_000,
                        output_tokens: 0
                    }
                )
                .is_some(),
                "{id}"
            );
        }
        // Four digits end other names too: only Mistral's are dates.
        assert_eq!(price_key("gpt-4-0613"), "gpt-4-0613");
        assert_eq!(
            price_key("deepseek-v4.1-flash-1017"),
            "deepseek-v4.1-flash-1017"
        );
    }
}

#[cfg(test)]
mod generations_tests {
    use super::*;

    fn usage() -> Usage {
        Usage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
        }
    }

    /// The price table's notes, where it gives the reason a model has no price.
    fn notes() -> Vec<String> {
        let table: serde_json::Value = serde_json::from_str(PRICES_JSON).unwrap();
        table["notes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap().to_owned())
            .collect()
    }

    /// Whether a note of the table names `what` as having no price known.
    fn said_unpriced(what: &str) -> bool {
        notes()
            .iter()
            .any(|n| n.contains(what) && n.contains("no price known"))
    }

    /// `mistral-large-2512` is Mistral Large 3, and the table's Mistral Large price is Large 4's:
    /// the dated id takes no price, and the table says why. A cloud's dated id of an older
    /// Mistral Large takes none either.
    #[test]
    fn mistral_large_2512_is_not_priced_at_large_4s_rates_and_is_unpriced_with_its_reason() {
        let large_4 = estimate_cost_usd("mistral-large-4-0", usage());
        assert!(large_4.is_some());
        for id in ["mistral-large-2512", "mistral.mistral-large-2407-v1:0"] {
            let priced = estimate_cost_usd(id, usage());
            assert_ne!(priced, large_4, "{id} at Large 4's rates");
            assert_eq!(priced, None, "{id}");
        }
        // The current model, by its alias, keeps Large 4's price.
        assert_eq!(estimate_cost_usd("mistral-large-latest", usage()), large_4);
        assert!(said_unpriced("mistral-large-2512"), "{:?}", notes());
    }

    /// Ministral 8B and 3B of October 2024 (`-2410`) are not Ministral 3 (`-2512`), whose prices
    /// the table holds.
    #[test]
    fn ministral_8b_and_3b_of_2410_are_not_priced_at_ministral_3s_rates_and_say_why() {
        for (old, current) in [
            ("ministral-8b-2410", "ministral-3-8b-25-12"),
            ("ministral-3b-2410", "ministral-3-3b-25-12"),
        ] {
            assert!(estimate_cost_usd(current, usage()).is_some(), "{current}");
            assert_eq!(estimate_cost_usd(old, usage()), None, "{old}");
            assert!(said_unpriced(old), "{old}: {:?}", notes());
        }
        // Ministral 3's own dated ids keep its prices.
        for (id, current) in [
            ("ministral-14b-2512", "ministral-3-14b-25-12"),
            ("ministral-8b-2512", "ministral-3-8b-25-12"),
            ("ministral-3b-2512", "ministral-3-3b-25-12"),
        ] {
            assert_eq!(
                estimate_cost_usd(id, usage()),
                estimate_cost_usd(current, usage()),
                "{id}"
            );
        }
    }

    /// Mistral Small 4 is `mistral-small-2603`: an older dated Mistral Small, Bedrock's included,
    /// is not priced at its rates.
    #[test]
    fn an_older_mistral_small_is_not_priced_at_small_4s_rates_and_says_why() {
        let small_4 = estimate_cost_usd("mistral-small-4-0-26-03", usage());
        assert!(small_4.is_some());
        assert_eq!(estimate_cost_usd("mistral-small-2603", usage()), small_4);
        for old in [
            "mistral-small-2506",
            "mistral-small-2503",
            "mistral-small-2501",
            "mistral-small-2409",
            "mistral.mistral-small-2402-v1:0",
        ] {
            assert_eq!(estimate_cost_usd(old, usage()), None, "{old}");
        }
        assert!(
            said_unpriced("Mistral Small before mistral-small-2603"),
            "{:?}",
            notes()
        );
    }

    /// Every Mistral name the table prices takes no price with a date it does not list as its
    /// generation's: January 2020 (`-2001`) is none of them. Without a date, or with `-latest`,
    /// it is the current model, and priced.
    #[test]
    fn a_mistral_name_with_a_date_of_another_generation_is_unpriced() {
        for name in [
            "mistral-large",
            "mistral-small",
            "ministral-14b",
            "ministral-8b",
            "ministral-3b",
            "mistral-embed",
            "codestral-embed",
        ] {
            assert!(estimate_cost_usd(name, usage()).is_some(), "{name}");
            let latest = format!("{name}-latest");
            assert!(estimate_cost_usd(&latest, usage()).is_some(), "{latest}");
            let dated = format!("{name}-2001");
            assert_eq!(estimate_cost_usd(&dated, usage()), None, "{dated}");
        }
    }
}
