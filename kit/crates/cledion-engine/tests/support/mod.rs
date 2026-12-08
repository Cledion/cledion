// Each test binary uses a part of these helpers.
#![allow(dead_code)]

use std::path::Path;

use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const KEY_HEX: &str = "4c4b1f1e6a0d2b9c8e7f6a5b4c3d2e1f00112233445566778899aabbccddeeff";
pub const NOW: &str = "2026-12-01T12:00:00Z";
pub const GOLDEN_1_1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/golden/1.1");
/// The capture recipe's collector output.
pub const CAPTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../capture/tests/fixtures/collector-traces.jsonl"
);

/// The store at `path`, opened with the key the tests' engines use.
pub fn open_store(path: &Path) -> rusqlite::Connection {
    open_store_with(path, KEY_HEX)
}

/// The store key `key_hex` (64 hex characters) stands for.
pub fn master_key(key_hex: &str) -> cledion_crypto::MasterKey {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(key_hex, &mut bytes).expect("key");
    cledion_crypto::MasterKey::from_bytes(bytes)
}

/// The store at `path`, opened with `key_hex`.
pub fn open_store_with(path: &Path, key_hex: &str) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).expect("open the store");
    let key = master_key(key_hex).db_key_hex();
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", key.as_str()))
        .expect("key the store");
    conn
}

pub fn now() -> OffsetDateTime {
    OffsetDateTime::parse(NOW, &Rfc3339).expect("fixed time")
}

const WORDS: &[&str] = &[
    "pallet", "copper", "flange", "gasket", "bracket", "valve", "sensor", "cable", "spring",
    "hinge", "bearing", "rotor", "filter", "nozzle", "clamp", "washer", "bolt", "panel", "relay",
    "socket", "switch", "lever", "pulley", "chain", "gear", "shaft", "seal", "tube", "frame",
    "plate", "rivet", "spacer", "bushing", "coupling", "manifold", "housing", "cover", "mount",
    "rail", "fitting", "adapter", "sleeve", "collar", "spindle", "pivot", "wheel", "axle",
    "damper", "duct", "grille",
];

/// A deterministic word stream: a linear congruential generator, seeded per call.
fn words(seed: u64, n: usize) -> String {
    let mut x = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push(WORDS[((x >> 33) % WORDS.len() as u64) as usize]);
    }
    out.join(" ")
}

fn kv(k: &str, v: Value) -> Value {
    json!({"key": k, "value": v})
}

fn s(v: &str) -> Value {
    json!({"stringValue": v})
}

fn nanos(t: i64) -> String {
    format!("{}000000000", t)
}

struct Call {
    trace: String,
    span: String,
    service: &'static str,
    prompt: Option<(&'static str, &'static str)>,
    model: &'static str,
    provider: &'static str,
    system: &'static str,
    user: String,
    output: String,
    tokens: (i64, i64),
    start: i64,
    millis: i64,
    session: String,
    user_id: String,
    error: bool,
}

fn span(c: &Call) -> Value {
    let mut attrs =
        vec![
        kv("gen_ai.operation.name", s("chat")),
        kv("gen_ai.provider.name", s(c.provider)),
        kv("gen_ai.request.model", s(c.model)),
        // OTLP's JSON writes an int64 as a string, some exporters as a number: the reader takes
        // both, so the export holds one of each.
        kv("gen_ai.usage.input_tokens", json!({"intValue": c.tokens.0.to_string()})),
        kv("gen_ai.usage.output_tokens", json!({"intValue": c.tokens.1})),
        kv("gen_ai.conversation.id", s(&c.session)),
        kv("user.id", s(&c.user_id)),
        kv(
            "gen_ai.system_instructions",
            s(&json!([{"type": "text", "content": c.system}]).to_string()),
        ),
        kv(
            "gen_ai.input.messages",
            s(&json!([{"role": "user", "parts": [{"type": "text", "content": c.user}]}])
                .to_string()),
        ),
        kv(
            "gen_ai.output.messages",
            s(&json!([{"role": "assistant", "parts": [{"type": "text", "content": c.output}]}])
                .to_string()),
        ),
    ];
    if let Some((name, version)) = c.prompt {
        attrs.push(kv("gen_ai.prompt.name", s(name)));
        attrs.push(kv("gen_ai.prompt.version", s(version)));
    }
    let end = c.start * 1000 + c.millis;
    json!({
        "traceId": c.trace,
        "spanId": c.span,
        "name": format!("chat {}", c.model),
        "kind": 3,
        "startTimeUnixNano": nanos(c.start),
        "endTimeUnixNano": format!("{end}000000"),
        "attributes": attrs,
        "status": {"code": if c.error { 2 } else { 1 }}
    })
}

fn calls() -> Vec<Call> {
    let base = OffsetDateTime::parse("2026-11-03T08:00:00Z", &Rfc3339)
        .expect("fixed time")
        .unix_timestamp();
    let mut out = Vec::new();
    for i in 0..700i64 {
        let supplier = format!("Supplier {:03}", i % 97);
        let total = 100 + (i * 37) % 9_000;
        let mut user = format!(
            "Invoice INV-{i:05} from {supplier}, {} units of {}. Total {total}.{:02} EUR.",
            3 + i % 40,
            words(i as u64, 24),
            i % 100
        );
        if i % 50 == 7 {
            user.push_str(" Pay to IBAN DE89 3704 0044 0532 0130 00.");
        }
        out.push(Call {
            trace: format!("{:032x}", 0x1000 + i),
            span: format!("{:016x}", 0xa000 + i),
            service: "billing-service",
            prompt: Some(("invoice-extract", if i < 350 { "3" } else { "4" })),
            model: if i % 10 == 9 {
                "local-model-x"
            } else {
                "claude-sonnet-5-5"
            },
            provider: if i % 10 == 9 { "local" } else { "anthropic" },
            system: "Extract the supplier, the invoice number and the total as JSON.",
            output: json!({
                "supplier": supplier,
                "invoice_number": format!("INV-{i:05}"),
                "total": total as f64 + (i % 100) as f64 / 100.0,
            })
            .to_string(),
            user,
            tokens: (600 + (i * 7) % 300, 40 + i % 30),
            start: base + i * 3_300 + (i * 17) % 60,
            millis: 800 + (i * 13) % 900,
            session: format!("c-{}", i / 2),
            user_id: format!("u-{}", i % 41),
            error: i % 37 == 5,
        });
    }
    for i in 0..120i64 {
        let n = if i % 3 == 2 { i - 1 } else { i };
        let queue = ["billing", "shipping", "returns"][(n % 3) as usize];
        out.push(Call {
            trace: format!("{:032x}", 0x9000 + i),
            span: format!("{:016x}", 0xf000 + i),
            service: "ticket-triage",
            prompt: None,
            model: "gpt-5.4-mini",
            provider: "openai",
            system: "Route the ticket to one queue.",
            user: format!("Ticket {n}: {}", words(10_000 + n as u64, 18)),
            output: json!({"queue": queue}).to_string(),
            tokens: (200 + i % 50, 6),
            start: base + 600 + i * 19_000,
            millis: 300 + (i * 11) % 400,
            session: format!("t-{i}"),
            user_id: format!("u-{}", i % 13),
            error: i % 29 == 3,
        });
    }
    out
}

/// Writes the synthetic OpenTelemetry export into `dir`.
pub fn write_otel(dir: &Path) {
    let mut text = String::new();
    for chunk in calls().chunks(25) {
        let mut by_service: Vec<(&str, Vec<Value>)> = Vec::new();
        for c in chunk {
            match by_service.iter_mut().find(|(s, _)| *s == c.service) {
                Some((_, spans)) => spans.push(span(c)),
                None => by_service.push((c.service, vec![span(c)])),
            }
        }
        let resource_spans: Vec<Value> = by_service
            .into_iter()
            .map(|(service, spans)| {
                json!({
                    "resource": {"attributes": [kv("service.name", s(service))]},
                    "scopeSpans": [{"scope": {"name": "synthetic"}, "spans": spans}]
                })
            })
            .collect();
        text.push_str(&json!({"resourceSpans": resource_spans}).to_string());
        text.push('\n');
    }
    std::fs::write(dir.join("export.jsonl"), text).expect("write the export");
}

/// The card the stub model drafts for the invoice process.
pub fn card_answer() -> Value {
    json!({
        "task": "Extract the supplier, the invoice number and the total from an invoice as JSON",
        "input_kind": "text",
        "output_kind": "json",
        "input_fields": [
            {"name": "invoice", "kind": "text", "required": true, "description": "The invoice text"}
        ],
        "output_fields": [
            {"name": "supplier", "kind": "text", "required": true, "description": "Who sent it"},
            {"name": "invoice_number", "kind": "text", "required": true, "description": "Its number"},
            {"name": "total", "kind": "number", "required": true, "description": "The amount due"}
        ],
        "rules": [{"text": "The total includes tax.", "evidence": ["s1", "s2"]}],
        "error_cost": "high",
        "error_cost_note": "A wrong total is paid.",
        "labelers": "accounts payable",
        "open_questions": ["Are credit notes in scope?"]
    })
}

/// Store-made values (ids, timestamps) and the placeholders they are compared as.
#[derive(Default)]
pub struct Scrub {
    pairs: Vec<(String, String)>,
}

impl Scrub {
    pub fn add(&mut self, value: &str, placeholder: &str) {
        if !value.is_empty() && !self.pairs.iter().any(|(v, _)| v == value) {
            self.pairs
                .push((value.to_string(), format!("<{placeholder}>")));
        }
    }

    /// Like [`Scrub::add`], with `replacement` written as it is.
    pub fn add_as(&mut self, value: &str, replacement: &str) {
        if !value.is_empty() && !self.pairs.iter().any(|(v, _)| v == value) {
            self.pairs
                .push((value.to_string(), replacement.to_string()));
        }
    }

    pub fn apply(&self, text: &str) -> String {
        let mut pairs: Vec<&(String, String)> = self.pairs.iter().collect();
        pairs.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        let mut out = text.to_string();
        for (value, placeholder) in pairs {
            out = out.replace(value.as_str(), placeholder);
        }
        out
    }
}

/// Compares `bytes` with `tests/golden/<name>`; with `UPDATE_GOLDEN=1` writes them instead.
pub fn golden(name: &str, bytes: &[u8]) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, bytes).expect("write golden");
        return;
    }
    let want = std::fs::read(&path).unwrap_or_else(|_| panic!("missing golden {name}"));
    if want != bytes {
        let got = String::from_utf8_lossy(bytes);
        let want = String::from_utf8_lossy(&want);
        let line = got
            .lines()
            .zip(want.lines())
            .position(|(a, b)| a != b)
            .map(|i| i + 1);
        panic!("{name} differs from its golden (first differing line: {line:?})");
    }
}

pub fn pretty<T: serde::Serialize>(value: &T) -> String {
    let mut s = serde_json::to_string_pretty(value).expect("serialize");
    s.push('\n');
    s
}
