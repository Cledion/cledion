//! One redaction set: every rule's synthetic secret is redacted, at every level, in plain text,
//! in JSON and in code; the secrets the redactor already found stay found; and ordinary text,
//! numbers and code stay as they are.
//!
//! Every secret here is built at run time (`support/samples.rs`), so the repository's secret scan
//! finds none in this file.

#[path = "support/samples.rs"]
mod samples;

use cledion_redact::{redact_json, redact_text, PrivacyLevel};
use samples::{
    all_samples, gitleaks_rules, gitleaks_sample, long_keys, longest_samples, piece_left,
    random_hex, random_value, Seeded, ORDINARY_WORDS,
};
use serde_json::json;

const LEVELS: [PrivacyLevel; 2] = [PrivacyLevel::Standard, PrivacyLevel::Strict];

#[test]
fn every_gitleaks_rule_gives_a_synthetic_sample_its_own_regex_takes() {
    let rules = gitleaks_rules();
    assert!(rules.len() >= 200, "{} rules", rules.len());
    let missing: Vec<&str> = rules
        .iter()
        .filter(|r| gitleaks_sample(r).is_none())
        .map(|r| r.id.as_str())
        .collect();
    assert!(missing.is_empty(), "no sample for {missing:?}");
}

/// The contexts a sample is put in: alone on a line, in prose between other lines, after a
/// quote, and as a JSON-escaped line of a larger text.
fn contexts(text: &str) -> Vec<String> {
    vec![
        text.to_string(),
        format!("first line\nthe value {text}\nlast line"),
        format!("\"{text}\""),
        format!(
            "{{\"note\": {}}}",
            serde_json::Value::String(text.to_string())
        ),
    ]
}

#[test]
fn every_rules_secret_is_redacted_in_text_and_json_at_every_level() {
    let mut kept = Vec::new();
    for sample in all_samples() {
        for level in LEVELS {
            for text in contexts(&sample.text) {
                let out = redact_text(&text, level).text;
                if out.contains(&sample.secret) {
                    kept.push(format!("{} (text, {level:?}): {out}", sample.rule));
                }
            }
            let mut value = json!({"messages": [{"role": "user", "content": sample.text}]});
            redact_json(&mut value, level);
            if value.to_string().contains(&sample.secret) {
                kept.push(format!("{} (json, {level:?}): {value}", sample.rule));
            }
        }
    }
    assert!(
        kept.is_empty(),
        "{} secrets kept:\n{}",
        kept.len(),
        kept.join("\n")
    );
}

/// No run of eight characters of a key is left at any level, in text or in JSON: where a shorter
/// rule takes the start of a longer key, the key goes whole. The shapes a test campaign found the
/// capture collector cutting in two, and every rule's sample at its longest.
#[test]
fn no_part_of_a_key_is_left_at_any_level() {
    let mut left = Vec::new();
    for sample in long_keys().into_iter().chain(longest_samples()) {
        for level in LEVELS {
            for text in contexts(&sample.text) {
                let out = redact_text(&text, level).text;
                if let Some(piece) = piece_left(&sample.secret, &out) {
                    left.push(format!(
                        "{} (text, {level:?}) leaves {piece}: {out}",
                        sample.rule
                    ));
                }
            }
            let mut value = json!({"messages": [{"role": "user", "content": sample.text}]});
            redact_json(&mut value, level);
            if let Some(piece) = piece_left(&sample.secret, &value.to_string()) {
                left.push(format!(
                    "{} (json, {level:?}) leaves {piece}: {value}",
                    sample.rule
                ));
            }
        }
    }
    assert!(
        left.is_empty(),
        "{} keys cut, a part left:\n{}",
        left.len(),
        left.join("\n")
    );
}

#[test]
fn a_redacted_sample_redacts_to_itself() {
    for sample in all_samples() {
        for level in LEVELS {
            let once = redact_text(&sample.text, level).text;
            let twice = redact_text(&once, level).text;
            assert_eq!(once, twice, "{}", sample.rule);
        }
    }
}

#[test]
fn a_random_value_under_a_key_like_json_key_is_redacted() {
    let mut rng = Seeded(0x0a11_0013);
    for key in [
        "aws_secret",
        "sig",
        "tok",
        "bearer",
        "clave",
        "Signatur",
        "x-signature",
    ] {
        let v = random_value(&mut rng, 32);
        let mut value = json!({ key: v });
        redact_json(&mut value, PrivacyLevel::Standard);
        assert!(!value.to_string().contains(&v), "{key}: {value}");
    }
    let h = random_hex(&mut rng, 40);
    let mut value = json!({"headers": {"X-Hub-Signature": h}});
    redact_json(&mut value, PrivacyLevel::Standard);
    assert!(!value.to_string().contains(&h), "{value}");
}

// ---- what the redactor already found stays found ---------------------------------------------

fn openai_key(rng: &mut Seeded) -> String {
    format!("sk-proj-{}", random_value(rng, 40))
}
fn anthropic_key(rng: &mut Seeded) -> String {
    format!("sk-ant-api03-{}", random_value(rng, 40))
}
fn github_token(rng: &mut Seeded) -> String {
    format!("ghp_{}", random_value(rng, 36))
}
fn slack_token(rng: &mut Seeded) -> String {
    format!("xoxb-{}-{}", "1234567890", random_value(rng, 24))
}
fn google_key(rng: &mut Seeded) -> String {
    format!("AIza{}", random_value(rng, 35))
}
fn aws_access_key(rng: &mut Seeded) -> String {
    let body: String = random_value(rng, 16)
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .collect();
    format!("AKIA{body}")
}
fn jwt(rng: &mut Seeded) -> String {
    format!(
        "eyJ{}.eyJ{}.{}",
        "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "zdWIiOiIxMjMifQ",
        random_value(rng, 43)
    )
}
fn pem(rng: &mut Seeded) -> String {
    let kind = ["PRIVATE", "KEY"].join(" ");
    format!(
        "-----BEGIN RSA {kind}-----\nMIIEow{}\n{}\n-----END RSA {kind}-----",
        random_value(rng, 58),
        random_value(rng, 64)
    )
}

/// The secrets a test campaign found masked before this set, each with the text it sits in:
/// none may be lost.
fn already_masked() -> Vec<(&'static str, String, String)> {
    let mut rng = Seeded(0x01d0_0013);
    let mut out: Vec<(&'static str, String, String)> = Vec::new();
    let v = openai_key(&mut rng);
    out.push(("sk-proj", format!("key = \"{v}\""), v));
    let v = anthropic_key(&mut rng);
    out.push(("sk-ant", format!("ANTHROPIC {v}"), v));
    let v = github_token(&mut rng);
    out.push(("ghp", format!("\"X-GH\": \"{v}\""), v));
    let v = slack_token(&mut rng);
    out.push(("xoxb", format!("\"X-Slack\": \"{v}\""), v));
    let v = google_key(&mut rng);
    out.push(("AIza", format!("\"X-Goog\": \"{v}\""), v));
    let v = aws_access_key(&mut rng);
    out.push(("AKIA", format!("akia = '{v}'"), v));
    let v = jwt(&mut rng);
    out.push(("jwt", format!("jwt = \"{v}\""), v));
    let v = pem(&mut rng);
    out.push((
        "pem",
        format!("long = \"\"\"{v}\"\"\""),
        v.lines().nth(1).unwrap().to_string(),
    ));
    let v = random_value(&mut rng, 40);
    out.push((
        "azure-account-key",
        format!("DefaultEndpointsProtocol=https;AccountName=store;AccountKey={v}==;EndpointSuffix=core.windows.net"),
        v,
    ));
    let v = format!("Pw{}", random_value(&mut rng, 12));
    out.push((
        "postgres-url",
        format!("DB: postgresql://svc:{v}@db.internal:5432/app"),
        v,
    ));
    let v = format!("Pw{}", random_value(&mut rng, 12));
    out.push((
        "mongodb-url",
        format!("mongo = \"mongodb+srv://svc:{v}@cluster0.example.net/app\""),
        v,
    ));
    let v = random_value(&mut rng, 24);
    out.push((
        "api_key-query",
        format!("https://api.example.com/v1/chat?api_key={v}"),
        v,
    ));
    let v = openai_key(&mut rng);
    out.push((
        "bearer",
        format!("headers = {{\"Authorization\": \"Bearer {v}\"}}"),
        v,
    ));
    let v = format!("Pw{}", random_value(&mut rng, 10));
    out.push(("db_password", format!("db_password = \"{v}\""), v));
    let v = format!("Pw{}", random_value(&mut rng, 10));
    out.push(("password-colon", format!("password: {v}"), v));
    out.push((
        "iban",
        "pay to DE89 3704 0044 0532 0130 00 today".into(),
        "0532 0130".into(),
    ));
    out.push((
        "card",
        "card 4111 1111 1111 1111 ok".into(),
        "1111 1111 1111".into(),
    ));
    out
}

#[test]
fn every_secret_found_before_is_still_found_at_every_level() {
    for (what, text, secret) in already_masked() {
        for level in LEVELS {
            let out = redact_text(&text, level).text;
            assert!(!out.contains(&secret), "{what} ({level:?}): {out}");
        }
    }
}

#[test]
fn email_addresses_and_phone_numbers_are_still_found_at_strict() {
    let text = "contact = \"ops.lead@example-corp.com +33 1 23 45 67 89\"";
    let out = redact_text(text, PrivacyLevel::Strict).text;
    assert!(!out.contains("ops.lead@example-corp.com"), "{out}");
    assert!(!out.contains("45 67 89"), "{out}");
    let kept = redact_text(text, PrivacyLevel::Standard).text;
    assert!(kept.contains("ops.lead@example-corp.com"), "{kept}");
}

// ---- what is no secret stays -------------------------------------------------------------------

/// Names, paths and calls that hold a key's prefix inside a word, and prompt phrases near the
/// words the rules key on, stay as they are at every level, in text and in JSON.
#[test]
fn ordinary_words_holding_a_key_prefix_stay_as_they_are() {
    for text in ORDINARY_WORDS {
        for level in LEVELS {
            assert_eq!(redact_text(text, level).text, text, "{level:?}");
            let mut value = json!({"messages": [{"role": "user", "content": text}]});
            redact_json(&mut value, level);
            assert_eq!(value["messages"][0]["content"], text, "{level:?}");
        }
    }
}

#[test]
fn ordinary_text_numbers_and_code_stay_as_they_are() {
    let texts = [
        "The model gpt-4o-mini-2024-07-18 answered in 1,240 ms on 2026-11-30T10:15:30Z.",
        "model = \"claude-3-5-sonnet-20241022\"  # the key point: keep it short",
        "token_count = 4096; max_tokens = 1200; secret_name = \"prod/db\"",
        "See https://docs.example.com/v1/guides/keys?lang=en&page=2#section-3 for more.",
        "def get_user_by_id_v2_handler(session_store, key_name): return None",
        "Rechnung 2026-118, Lieferschein Nr. 4711, Betrag 1.240,00 EUR",
        "path = \"/usr/lib/python3.11/site-packages/openai/_client.py\"",
        "trace 4bf92f3577b34da6a3ce929d0e0e4736 span 00f067aa0ba902b7",
    ];
    for text in texts {
        for level in LEVELS {
            let out = redact_text(text, level).text;
            assert_eq!(out, text, "{level:?}");
        }
    }
}
