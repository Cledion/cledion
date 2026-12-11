//! The shapes a review of the redaction set found kept or over-masked: a label and its value in
//! two JSON leaves, percent-encoded and `@`-holding URL passwords, passwords on a command line, an
//! environment lookup's default, ids after common words, and what `secret_rule` names.
//!
//! Every value is made up and built at run time, so the repository's secret scan finds none here.

#[path = "support/samples.rs"]
mod samples;

use cledion_redact::{redact_code, redact_json, redact_text, secret_rule, PrivacyLevel};
use samples::{random_value, Seeded};
use serde_json::json;

const LEVELS: [PrivacyLevel; 2] = [PrivacyLevel::Standard, PrivacyLevel::Strict];

/// A made-up random value, and a made-up word-like password.
fn values() -> (String, String) {
    let mut rng = Seeded(0x0e71_e700_0013);
    (random_value(&mut rng, 32), ["Summer", "2024", "!"].concat())
}

#[test]
fn a_label_and_its_value_in_two_json_leaves_are_masked() {
    let (random, password) = values();
    let shapes = [
        json!({"argv": ["deploy", "--token", random]}),
        json!({"command": ["curl", "--api-key", random, "https://x.test"]}),
        json!({"args": ["--password", password, "--verbose"]}),
        json!({"env": [{"name": "STRIPE_SECRET", "value": random}]}),
        json!({"headers": [{"name": "X-Api-Key", "value": random}]}),
        json!({"attributes": [{"key": "api_key", "value": {"stringValue": random}}]}),
        json!({"env": [{"name": "DB_PASSWORD", "value": password}]}),
    ];
    for shape in shapes {
        for level in LEVELS {
            let mut v = shape.clone();
            redact_json(&mut v, level);
            let out = v.to_string();
            assert!(
                !out.contains(&random) && !out.contains(&password),
                "{level:?}: {shape} -> {out}"
            );
        }
    }
    // the label words and the other items stay
    let mut v = json!({"argv": ["deploy", "--token", random, "--verbose"]});
    redact_json(&mut v, PrivacyLevel::Standard);
    assert_eq!(v["argv"][0], "deploy");
    assert_eq!(v["argv"][1], "--token");
    assert_eq!(v["argv"][3], "--verbose");
    let mut plain = json!({"env": [{"name": "REGION", "value": "eu-central-1"}],
        "argv": ["--model", "gpt-4o-mini", "--max-tokens", "1200"]});
    let before = plain.clone();
    redact_json(&mut plain, PrivacyLevel::Standard);
    assert_eq!(plain, before);
}

#[test]
fn a_percent_encoded_url_password_or_query_secret_is_masked() {
    let (random, password) = values();
    let encoded = password.replace('!', "%21");
    for text in [
        format!("go to ?next=https%3A%2F%2Fadmin%3A{random}%40db.internal.test%2Fx"),
        format!("search ?q=1%26password%3D{encoded}%26lang%3Den"),
        format!("cb=https%3A%2F%2Fapp.test%2Fcb%3Ftoken%3D{random}"),
    ] {
        for level in LEVELS {
            let out = redact_text(&text, level).text;
            assert!(
                !out.contains(&random) && !out.contains(&encoded),
                "{level:?}: {out}"
            );
        }
    }
}

#[test]
fn a_url_password_holding_an_at_sign_is_masked_whole() {
    let (random, password) = values();
    let text = format!("clone https://deploy:{random}@{password}@git.internal.test/r.git now");
    for level in LEVELS {
        let out = redact_text(&text, level).text;
        assert!(
            !out.contains(&random) && !out.contains(&password),
            "{level:?}: {out}"
        );
        assert!(out.contains("git.internal.test/r.git"), "{out}");
    }
}

#[test]
fn a_password_on_a_command_line_is_masked() {
    let (_, password) = values();
    for text in [
        format!("curl -u admin:{password} https://x.test"), // gitleaks:allow
        format!("curl --user admin:{password} https://x.test"), // gitleaks:allow
        format!("mysql -uroot -p{password} appdb"),
        format!("mysqldump --password {password} appdb"),
    ] {
        for level in LEVELS {
            let out = redact_text(&text, level).text;
            assert!(!out.contains(&password), "{level:?}: {out}");
            let code = redact_code(&text, level).text;
            assert!(!code.contains(&password), "{level:?} as code: {code}");
        }
    }
    for kept in [
        "mkdir -p build/out",
        "ssh -p 2222 host",
        "docker run -u 1000 image",
    ] {
        assert_eq!(redact_text(kept, PrivacyLevel::Standard).text, kept);
    }
}

#[test]
fn the_default_of_an_environment_lookup_is_masked() {
    let (random, password) = values();
    for (text, secret) in [
        (
            format!("password = os.getenv(\"DB_PASSWORD\", \"{password}\")"),
            &password,
        ),
        (
            format!("key = os.environ.get('OPENAI_API_KEY', '{random}')"),
            &random,
        ),
        (
            format!("const t = process.env.API_TOKEN || \"{random}\";"),
            &random,
        ),
    ] {
        for level in LEVELS {
            for out in [
                redact_text(&text, level).text,
                redact_code(&text, level).text,
            ] {
                assert!(!out.contains(secret.as_str()), "{level:?}: {out}");
            }
        }
    }
    // a lookup with no default, or a default that is no secret, stays in code
    for kept in [
        "password = os.getenv(\"DB_PASSWORD\")",
        "region = os.getenv(\"AWS_REGION\", \"eu-central-1\")",
    ] {
        assert_eq!(redact_code(kept, PrivacyLevel::Standard).text, kept);
    }
}

#[test]
fn ids_after_common_words_and_model_names_stay() {
    let texts = [
        "the API returned request id req_011CUgxyz123ABCdef456GHI",
        "access granted to user 42 for order A7B3C9D2E5F1G4H8",
        "tokens: in 1234 out 56, model gpt-4o-mini-2024-07-18, id chatcmpl-9f8e7d6c5b4a3f2e1d0c",
        "{\"session_id\": \"550e8400-e29b-41d4-a716-446655440000\"}",
        "arn:aws:bedrock:us-east-1:123456789012:provisioned-model/a1b2c3d4e5f6",
        "pin the order 9F8E7D6C5B4A3F2E1D0C to the top",
    ];
    for text in texts {
        for level in LEVELS {
            assert_eq!(redact_text(text, level).text, text, "{level:?}");
        }
    }
    let mut v = json!({"session_id": "550e8400-e29b-41d4-a716-446655440000",
        "model": "arn:aws:bedrock:us-east-1:123456789012:provisioned-model/a1b2c3d4e5f6"});
    let before = v.clone();
    redact_json(&mut v, PrivacyLevel::Standard);
    assert_eq!(v, before);
    // the same words as part of a key's name still label its value
    let (random, _) = values();
    for text in [
        format!("api_key: {random}"),
        format!("access_token = {random}"),
        format!("session_token {random}"),
        format!("aws_secret {random}"),
    ] {
        assert!(
            !redact_text(&text, PrivacyLevel::Standard)
                .text
                .contains(&random),
            "{text}"
        );
    }
}

#[test]
fn secret_rule_names_the_most_specific_rule_and_never_a_placeholder() {
    assert_eq!(
        secret_rule(Some("password"), "changeme"),
        Some("cledion:password-assignment")
    );
    let stripe = ["sk_live_", &"Ab3Cd4".repeat(5)].concat();
    assert_eq!(
        secret_rule(Some("api_key"), &stripe),
        Some("cledion:service-key")
    );
    for placeholder in [
        "${OPENAI_API_KEY}",
        "<your-key-here>",
        "{{ api_key }}",
        "os.environ['OPENAI_API_KEY']",
        "process.env.OPENAI_API_KEY",
        "$OPENAI_API_KEY",
    ] {
        for name in [Some("api_key"), Some("password"), None] {
            assert_eq!(
                secret_rule(name, placeholder),
                None,
                "{name:?} {placeholder}"
            );
        }
    }
}
