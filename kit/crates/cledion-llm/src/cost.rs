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

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Price {
    input_per_mtok_usd: f64,
    output_per_mtok_usd: f64,
    #[serde(default)]
    cache_read_per_mtok_usd: Option<f64>,
    #[serde(default)]
    cache_write_per_mtok_usd: Option<f64>,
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

/// Estimated USD cost, `usage.input_tokens` being uncached; a missing cache rate makes it a floor.
pub fn estimate_cached_cost_usd(model: &str, usage: Usage, cache: CacheUsage) -> Option<f64> {
    let models = &table()?.models;
    let price = models
        .get(model)
        .or_else(|| models.get(&price_key(model)))?;
    let at = |tokens: u32, rate: Option<f64>| f64::from(tokens) * rate.unwrap_or(0.0) / 1_000_000.0;
    Some(
        at(usage.input_tokens, Some(price.input_per_mtok_usd))
            + at(cache.read_tokens, price.cache_read_per_mtok_usd)
            + at(cache.write_tokens, price.cache_write_per_mtok_usd)
            + at(usage.output_tokens, Some(price.output_per_mtok_usd)),
    )
}

/// Rough token estimate before a call: characters / 4, rounded up.
pub fn approx_tokens(text: &str) -> u32 {
    let chars = text.chars().count();
    u32::try_from(chars.div_ceil(4)).unwrap_or(u32::MAX)
}

/// The price-list name of a model id as traces record it: without a provider path
/// (`publishers/google/models/…`), a Bedrock region or vendor prefix (`eu.anthropic.…`), a
/// Bedrock version (`-v1:0`), a Vertex version (`@001`) or a release date (`-20261101`).
pub fn price_key(model: &str) -> String {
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
    // -20261101
    if let Some(i) = m.rfind('-') {
        let tail = &m[i + 1..];
        if tail.len() == 8 && tail.chars().all(|c| c.is_ascii_digit()) {
            m.truncate(i);
        }
    }
    m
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
