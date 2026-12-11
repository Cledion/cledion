//! Text redaction: every case of the earlier Python redaction's tests, with `<PII:TYPE>`
//! mapped to this crate's `[KIND]` placeholders and `keep=PERSONAL_TYPES` to
//! `PrivacyLevel::Standard`.
//!
//! Secret-looking samples are assembled at runtime so the repository never contains a
//! literal token.

use cledion_redact::patterns::{iban_valid, is_card_number, is_phone_number, luhn_valid};
use cledion_redact::{find_personal, find_secrets, redact_text, Kind, PrivacyLevel, Span};

const NBSP: &str = "\u{a0}";
const NNBSP: &str = "\u{202f}";

fn aws_access() -> String {
    format!("AKIA{}", "Z7Q2".repeat(4))
}
fn aws_secret() -> String {
    ["wJalrXUt", "nFEMIK7MDENGbPxRfiCY", "Zq9Lm3Np4Rs5"].concat()
}
fn github() -> String {
    format!("ghp_{}XyZw", "R2d2C3po".repeat(4))
}
fn github_fine() -> String {
    format!("github_pat_{}_{}", "11ABCDEFG0".repeat(2), "q".repeat(59))
}
fn slack() -> String {
    ["xoxb-", "123456789012-", "AbCdEfGhIjKlMnOp"].concat()
}
fn slack_hook() -> String {
    format!(
        "https://hooks.slack.com/services/T0000AAAA/B0000BBBB/{}",
        "x".repeat(24)
    )
}
fn gcp_key() -> String {
    ["AIza", "Sy", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"].concat()
}
fn gcp_token() -> String {
    format!("ya29.a0AfH6SMC{}", "x".repeat(30))
}
fn jwt() -> String {
    // base64url of {"alg":"HS256","typ":"JWT"} . {"sub":"123"} . signature
    format!(
        "eyJ{}.eyJ{}.{}",
        "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "zdWIiOiIxMjMifQ",
        "s".repeat(43)
    )
}
fn pem() -> String {
    // Its armour lines are put together too, so no secret scan reads a key block in this file.
    let armour = |edge: &str| format!("-----{edge} RSA PRIVATE KEY-----");
    format!(
        "{}\nMIIEow{}\n{}",
        armour("BEGIN"),
        "A".repeat(60),
        armour("END")
    )
}
fn pg_url() -> String {
    [
        "postgres",
        "ql://svc_user:",
        "S3cr3t-pw",
        "@db.internal:5432/app",
    ]
    .concat()
}
fn ado() -> String {
    [
        "Server=tcp:sql01;Database=erp;User Id=sa;",
        "Password=",
        "Tr0ub4dor&3;",
    ]
    .concat()
}
fn openai_key() -> String {
    format!("sk-proj-{}", "Ab3dEf7hIj".repeat(4))
}
fn anthropic_key() -> String {
    format!("sk-ant-api03-{}", "Q2w3E4r5T6".repeat(5))
}

/// The spans `redact_text` replaced, read back from the detectors: secrets, and at Strict the
/// personal data too, fused into the secret it overlaps ("pw@db.internal" in a DSN).
fn spans(text: &str, level: PrivacyLevel) -> Vec<Span> {
    let mut all = find_secrets(text);
    if level == PrivacyLevel::Strict {
        for personal in find_personal(text) {
            match all
                .iter_mut()
                .find(|s| s.start < personal.end && personal.start < s.end)
            {
                Some(secret) => {
                    secret.start = secret.start.min(personal.start);
                    secret.end = secret.end.max(personal.end);
                }
                None => all.push(personal),
            }
        }
    }
    all.sort_by_key(|s| s.start);
    all
}

fn kinds(text: &str, level: PrivacyLevel) -> Vec<Kind> {
    spans(text, level).into_iter().map(|s| s.kind).collect()
}

#[test]
fn detects_each_kind_at_strict() {
    let cases: Vec<(String, Kind)> = vec![
        (format!("key {} here", aws_access()), Kind::ApiKey),
        (
            format!("aws_secret_access_key = {}", aws_secret()),
            Kind::ApiKey,
        ),
        (format!("token {}", github()), Kind::ApiKey),
        (format!("token {}", github_fine()), Kind::ApiKey),
        (format!("bot {}", slack()), Kind::ApiKey),
        (format!("hook {}", slack_hook()), Kind::Token),
        (format!("key={}", gcp_key()), Kind::ApiKey),
        (format!("Bearer {}", gcp_token()), Kind::Token),
        (format!("Authorization: Bearer {}", jwt()), Kind::Token),
        (format!("{}\n", pem()), Kind::PrivateKey),
        (format!("dsn {}", pg_url()), Kind::ConnectionString),
        (ado(), Kind::ConnectionString),
        (format!("OPENAI {}", openai_key()), Kind::ApiKey),
        (format!("key: {}", anthropic_key()), Kind::ApiKey),
        ("password: hunter2-and-more".into(), Kind::Password),
        ("Password : \"with space\"".into(), Kind::Password),
        (
            "write to jane.doe+invoices@example.co.uk today".into(),
            Kind::Email,
        ),
        ("IBAN DE89 3704 0044 0532 0130 00".into(), Kind::Iban),
        ("IBAN GB82WEST12345698765432.".into(), Kind::Iban),
        ("FR1420041010050500013M02606".into(), Kind::Iban),
        ("card 4111 1111 1111 1111".into(), Kind::Card),
        ("card 5555-5555-5555-4444".into(), Kind::Card),
        ("amex 378282246310005".into(), Kind::Card),
        ("call +49 151 23456789".into(), Kind::Phone),
        ("call +1 (555) 123-4567".into(), Kind::Phone),
        ("call (555) 123-4567".into(), Kind::Phone),
        ("tél 06 12 34 56 78".into(), Kind::Phone),
        ("Tel. 030 1234567".into(), Kind::Phone),
        ("UK 07700 900123".into(), Kind::Phone),
    ];
    for (text, kind) in cases {
        let redacted = redact_text(&text, PrivacyLevel::Strict);
        assert_eq!(kinds(&text, PrivacyLevel::Strict), vec![kind], "{text:?}");
        assert!(redacted.text.contains(kind.placeholder()), "{text:?}");
        assert_eq!(redacted.counts.get(&kind), Some(&1), "{text:?}");
        for span in spans(&text, PrivacyLevel::Strict) {
            assert!(
                !redacted.text.contains(&text[span.start..span.end]),
                "{text:?} left its span in {:?}",
                redacted.text
            );
        }
    }
}

#[test]
fn ignores_lookalikes_at_strict() {
    let cases = [
        "Invoice INV-2026-0042 for 1,234.56 EUR is due on 2026-10-29.",
        "Meeting 01.02.2026 at 09:30 in room 4.12",
        "Version 1.0.0, build 20261029, order 12345678",
        "card 4111 1111 1111 1112", // fails Luhn
        // fails mod 97, and no 13 to 19 of its digits in a row pass Luhn
        "IBAN DE89170400440532013001X",
        "user@localhost has no TLD",
        "1111 1111 1111 1111 1111", // 20 digits, too long for a card
        "AKIA-not-a-key and ghp_short",
        "ip 10.0.0.1 port 5432",
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
        "sk-short and sk-ant- alone",
        "password: [PASSWORD] already redacted",
    ];
    for text in cases {
        let redacted = redact_text(text, PrivacyLevel::Strict);
        assert_eq!(redacted.text, text, "{text:?}");
        assert!(redacted.counts.is_empty(), "{text:?}");
        assert!(spans(text, PrivacyLevel::Strict).is_empty(), "{text:?}");
    }
}

#[test]
fn luhn() {
    assert!(luhn_valid("79927398713"));
    assert!(!luhn_valid("79927398710"));
    assert!(!luhn_valid("7"));
    assert!(is_card_number("4111-1111-1111-1111"));
    assert!(!is_card_number("0000 0000 0000 0000")); // Luhn-valid but a single repeated digit
    assert!(!is_card_number("4111 1111 1111")); // 12 digits
}

#[test]
fn iban_checksum() {
    assert!(iban_valid("DE89 3704 0044 0532 0130 00"));
    assert!(iban_valid("gb82 west 1234 5698 7654 32"));
    assert!(!iban_valid("DE89 3704 0044 0532 0130 01"));
    assert!(!iban_valid("DE89"));
}

#[test]
fn phone_rules() {
    assert!(is_phone_number("+49 151 23456789"));
    assert!(!is_phone_number("01.02.2026"));
    assert!(!is_phone_number("+49 151"));
}

#[test]
fn card_followed_by_other_digits_is_still_caught() {
    let text = "card 4111 1111 1111 1111 12 thanks";
    let redacted = redact_text(text, PrivacyLevel::Strict);
    assert_eq!(redacted.text, "card [CARD] 12 thanks");
    assert_eq!(kinds(text, PrivacyLevel::Strict), vec![Kind::Card]);
}

#[test]
fn iban_followed_by_bic_keeps_the_bic() {
    let redacted = redact_text(
        "DE89 3704 0044 0532 0130 00 BIC COBADEFFXXX",
        PrivacyLevel::Strict,
    );
    assert_eq!(redacted.text, "[IBAN] BIC COBADEFFXXX");
}

#[test]
fn mixed_text_and_offsets() {
    let text = format!(
        "Hi, I'm at jane@example.com, card 4111111111111111, key {}.",
        aws_access()
    );
    let redacted = redact_text(&text, PrivacyLevel::Strict);
    assert_eq!(
        redacted.text,
        "Hi, I'm at [EMAIL], card [CARD], key [API_KEY]."
    );
    let hits = spans(&text, PrivacyLevel::Strict);
    assert_eq!(
        hits.iter().map(|h| h.kind).collect::<Vec<_>>(),
        vec![Kind::Email, Kind::Card, Kind::ApiKey]
    );
    assert_eq!(&text[hits[0].start..hits[0].end], "jane@example.com");
    assert_eq!(
        redacted.counts,
        [(Kind::Email, 1), (Kind::Card, 1), (Kind::ApiKey, 1)]
            .into_iter()
            .collect()
    );
}

#[test]
fn redaction_is_idempotent() {
    let text = format!(
        "{} jane@example.com +49 151 23456789 {} DE89 3704 0044 0532 0130 00 password: x1y2z3",
        pg_url(),
        jwt()
    );
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        let once = redact_text(&text, level);
        let twice = redact_text(&once.text, level);
        assert_eq!(twice.text, once.text);
        assert!(twice.counts.is_empty(), "{:?}", twice.counts);
    }
}

#[test]
fn unterminated_private_key_fails_closed() {
    let text = [
        "-----BEGIN ",
        "PRIVATE KEY-----\nMIIEvQIBADANBg and the rest",
    ]
    .concat();
    let redacted = redact_text(&text, PrivacyLevel::Standard);
    assert_eq!(redacted.text, "[PRIVATE_KEY]");
    assert_eq!(kinds(&text, PrivacyLevel::Standard), vec![Kind::PrivateKey]);
}

#[test]
fn spans_never_carry_values() {
    let hits = find_personal("mail jane@example.com");
    assert!(!format!("{hits:?}").contains("jane"));
    let hit = serde_json::to_string(&hits[0]).unwrap();
    assert_eq!(hit, r#"{"start":5,"end":21,"kind":"EMAIL"}"#);
}

#[test]
fn personal_data_kept_at_standard_secrets_never() {
    let card = format!("4111 {}1111", "1111 ".repeat(2));
    let text = format!(
        "jane@example.com +49 151 23456789 card {card} {} {}",
        jwt(),
        pg_url()
    );
    let standard = redact_text(&text, PrivacyLevel::Standard);
    assert!(standard
        .text
        .starts_with("jane@example.com +49 151 23456789 card [CARD] [TOKEN] "));
    assert_eq!(
        standard.counts.keys().copied().collect::<Vec<_>>(),
        vec![Kind::Card, Kind::Token, Kind::ConnectionString]
    );
    assert_eq!(
        redact_text(&format!("card {card}"), PrivacyLevel::Standard).text,
        "card [CARD]"
    );
    assert!(find_secrets("mail jane@example.com").is_empty());
    assert_eq!(
        redact_text("mail jane@example.com", PrivacyLevel::Strict).text,
        "mail [EMAIL]"
    );
    assert_eq!(
        redact_text("mail jane@example.com", PrivacyLevel::Standard).text,
        "mail jane@example.com"
    );
    let strict = redact_text(&text, PrivacyLevel::Strict);
    assert!(strict
        .text
        .starts_with("[EMAIL] [PHONE] card [CARD] [TOKEN] "));
}

#[test]
fn kinds_know_what_is_a_secret() {
    for kind in [
        Kind::Card,
        Kind::Iban,
        Kind::Token,
        Kind::ApiKey,
        Kind::ConnectionString,
        Kind::PrivateKey,
        Kind::Password,
        Kind::Unsure,
    ] {
        assert!(kind.is_secret(), "{kind:?}");
    }
    assert!(!Kind::Email.is_secret());
    assert!(!Kind::Phone.is_secret());
    assert_eq!(
        serde_json::to_string(&Kind::ApiKey).unwrap(),
        r#""API_KEY""#
    );
    assert_eq!(
        serde_json::to_string(&Kind::ConnectionString).unwrap(),
        r#""CONNECTION_STRING""#
    );
    assert_eq!(
        serde_json::to_string(&PrivacyLevel::Strict).unwrap(),
        r#""strict""#
    );
    let schema = schemars::schema_for!(Kind);
    assert!(serde_json::to_string(&schema)
        .unwrap()
        .contains("PRIVATE_KEY"));
}

// --- regression 1: a lookalike never hides the real number right after it ----------------

#[test]
fn the_real_number_after_a_lookalike_is_redacted() {
    let cases = [
        (
            "USt-IdNr DE123456789 IBAN DE89 3704 0044 0532 0130 00",
            "USt-IdNr DE123456789 IBAN [IBAN]",
        ),
        ("Ref 1234 4111 1111 1111 1111", "Ref 1234 [CARD]"),
        ("order 9 4111 1111 1111 1111 paid", "order 9 [CARD] paid"),
    ];
    for (text, expected) in cases {
        assert_eq!(
            redact_text(text, PrivacyLevel::Strict).text,
            expected,
            "{text:?}"
        );
    }
}

#[test]
fn a_run_of_ones_is_still_no_card() {
    let text = "1111 1111 1111 1111 1111";
    assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    assert!(find_secrets(text).is_empty());
}

// --- regression 2: IBANs and cards as people write them ------------------------------------

#[test]
fn written_variants_are_redacted_at_standard() {
    let cases = [
        (
            "iban de89 3704 0044 0532 0130 00".to_string(),
            "iban [IBAN]",
        ),
        (
            "iban de89370400440532013000 thanks".to_string(),
            "iban [IBAN] thanks",
        ),
        (
            format!(
                "IBAN {}",
                "FR76 3000 6000 0112 3456 7890 189".replace(' ', NBSP)
            ),
            "IBAN [IBAN]",
        ),
        (
            format!("IBAN {}", "DE89 3704 0044 0532 0130 00".replace(' ', NNBSP)),
            "IBAN [IBAN]",
        ),
        ("card 4111.1111.1111.1111".to_string(), "card [CARD]"),
        (
            format!("card 4111{NBSP}1111{NBSP}1111{NBSP}1111"),
            "card [CARD]",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(
            redact_text(&text, PrivacyLevel::Standard).text,
            expected,
            "{text:?}"
        );
    }
}

#[test]
fn lookalikes_stay_at_standard() {
    let cases = [
        "Version 1.0.0, build 20261029, order 12345678",
        "ip 10.0.0.1 port 5432",
        "de12 is not an iban and neither is ab12cd",
        "card 4111.1111.1111.1112", // fails Luhn
    ];
    for text in cases {
        let redacted = redact_text(text, PrivacyLevel::Standard);
        assert_eq!(redacted.text, text, "{text:?}");
        assert!(redacted.counts.is_empty());
    }
}

// --- regression 3: a quoted password in a connection string ------------------------------

#[test]
fn a_quoted_password_is_redacted() {
    let secret = ["Tr0ub4dor", "&3;x"].concat();
    let cases = [
        format!("Server=db1;User Id=sa;Password=\"{secret}\";"),
        format!("Server=db1;User Id=sa;Password='{secret}';"),
        format!("Pwd = \"{secret}\""),
    ];
    for text in cases {
        let redacted = redact_text(&text, PrivacyLevel::Standard);
        assert_eq!(
            kinds(&text, PrivacyLevel::Standard),
            vec![Kind::ConnectionString],
            "{text:?}"
        );
        assert!(!redacted.text.contains("Tr0ub4dor"), "{text:?}");
    }
}

#[test]
fn a_password_written_as_json_is_redacted_and_the_json_stays_valid() {
    let cases = [
        (
            r#"{"password":"hunter2 x"}"#,
            r#"{"password":"[PASSWORD]"}"#,
        ),
        (
            r#"{"password": "hunter2 x"}"#,
            r#"{"password": "[PASSWORD]"}"#,
        ),
        (r#"{"password":"a\"b c"}"#, r#"{"password":"[PASSWORD]"}"#),
        (
            r#"{"name":"login","arguments":"{\"password\":\"hunter2 x\"}"}"#,
            r#"{"name":"login","arguments":"{\"password\":\"[PASSWORD]\"}"}"#,
        ),
        (
            r#"{"arguments":"{\"pwd\": \"a\\\"b\"}"}"#,
            r#"{"arguments":"{\"pwd\": \"[PASSWORD]\"}"}"#,
        ),
        ("{'passwd': 'hunter2 x'}", "{'passwd': '[PASSWORD]'}"),
        ("db_password=hunter2", "db_password=[PASSWORD]"),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected) in cases {
            let once = redact_text(text, level);
            assert_eq!(once.text, expected, "{level:?}: {text:?}");
            assert_eq!(once.counts.get(&Kind::Password), Some(&1), "{text:?}");
            if text.starts_with("{\"") {
                let value: serde_json::Value = serde_json::from_str(&once.text).unwrap();
                if let Some(inner) = value["arguments"].as_str() {
                    serde_json::from_str::<serde_json::Value>(inner).unwrap();
                }
            }
            let twice = redact_text(&once.text, level);
            assert_eq!(twice.text, once.text);
            assert!(twice.counts.is_empty(), "{text:?}: {:?}", twice.counts);
        }
    }
    for text in [r#"{"pass": true}"#, r#"{"passwordHint":"the usual"}"#] {
        assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    }
}

#[test]
fn a_quoted_pass_key_loses_its_string_and_keeps_a_verdict() {
    let cases = [
        (r#"{"pass": "hunter2 x"}"#, r#"{"pass": "[PASSWORD]"}"#),
        (r#"{"Pass":"a\"b"}"#, r#"{"Pass":"[PASSWORD]"}"#),
        ("{'pass': 'hunter2'}", "{'pass': '[PASSWORD]'}"),
        (
            r#"{"arguments":"{\"pass\":\"hunter2 x\"}"}"#,
            r#"{"arguments":"{\"pass\":\"[PASSWORD]\"}"}"#,
        ),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected) in cases {
            let once = redact_text(text, level);
            assert_eq!(once.text, expected, "{level:?}: {text:?}");
            assert_eq!(
                once.counts,
                [(Kind::Password, 1)].into_iter().collect(),
                "{text:?}"
            );
            let twice = redact_text(&once.text, level);
            assert_eq!(twice.text, once.text);
            assert!(twice.counts.is_empty(), "{text:?}: {:?}", twice.counts);
        }
    }
    for text in [
        r#"{"pass": true, "score": 0.8}"#,
        r#"{"pass": 5}"#,
        r#"{"pass": ""}"#,
        r#"{"bypass": "cache"}"#,
        "Test pass: 5 of 6",
    ] {
        assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    }
}

#[test]
fn a_bare_pass_in_prose_is_masked_unless_its_value_is_a_number_or_a_fraction() {
    let cases = [
        ("pass: hunter2", "pass: [PASSWORD]"),
        (
            "wifi Pass:hunter2 at the desk",
            "wifi Pass:[PASSWORD] at the desk",
        ),
        ("the pass: 'two words' then", "the pass: [PASSWORD] then"),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected) in cases {
            let once = redact_text(text, level);
            assert_eq!(once.text, expected, "{level:?}: {text:?}");
            assert_eq!(once.counts, [(Kind::Password, 1)].into_iter().collect());
            let twice = redact_text(&once.text, level);
            assert_eq!(twice.text, once.text);
            assert!(twice.counts.is_empty(), "{text:?}: {:?}", twice.counts);
        }
    }
    for text in [
        "Test pass: 5 of 6",
        "pass: 5/6",
        "pass: 0.83",
        "pass: 92%",
        "pass: 1,5",
        "bypass: cache",
        "Passport: on file",
        "pass: [PASSWORD]",
    ] {
        assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    }
}

#[test]
fn a_bare_pass_keeps_a_verdict_and_masks_a_quoted_value_to_its_closing_quote() {
    let cases = [
        (r#"pass: "alpha\"beta""#, "pass: [PASSWORD]"),
        (r"pass: 'it\'s mine' then", "pass: [PASSWORD] then"),
        ("pass: trueblue", "pass: [PASSWORD]"),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected) in cases {
            let once = redact_text(text, level);
            assert_eq!(once.text, expected, "{level:?}: {text:?}");
            assert_eq!(once.counts, [(Kind::Password, 1)].into_iter().collect());
        }
    }
    for text in [
        "pass: true",
        "pass: false",
        "Pass: yes",
        "pass: no",
        "pass: OK",
        "pass: fail",
        r#"pass: "true""#,
        "Result: pass: PASS",
        "First pass: the model reads the page",
    ] {
        assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    }
}

#[test]
fn a_basic_credential_in_latin_1_is_redacted() {
    // base64 of "user:caf" and the ISO-8859-1 byte 0xE9
    let latin = ["dXNlcjpj", "YWbp"].concat();
    let text = format!("Authorization header: Basic {latin}");
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        let once = redact_text(&text, level);
        assert_eq!(once.text, "Authorization header: Basic [TOKEN]");
        assert_eq!(once.counts, [(Kind::Token, 1)].into_iter().collect());
    }
    // "user:", the C1 control byte 0x85, "ab"; and "user" with 0xE9 and no colon
    for kept in [["dXNlcjqF", "YWI="].concat(), ["dXNlcuk", "="].concat()] {
        let text = format!("Basic {kept}");
        assert_eq!(redact_text(&text, PrivacyLevel::Strict).text, text);
    }
}

#[test]
fn only_an_exact_placeholder_escapes_an_assignment() {
    let cases = [
        (r#"{"password":"[abc123"}"#, r#"{"password":"[PASSWORD]"}"#),
        (r#"{"api_key": "[x] y"}"#, r#"{"api_key": "[API_KEY]"}"#),
        ("password=[abc123", "[CONNECTION]"),
        ("db_password=[abc123", "db_password=[PASSWORD]"),
        ("client_secret: [abc]123", "client_secret: [API_KEY]"),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected) in cases {
            let once = redact_text(text, level);
            assert_eq!(once.text, expected, "{level:?}: {text:?}");
            let twice = redact_text(&once.text, level);
            assert_eq!(twice.text, once.text, "{text:?}");
            assert!(twice.counts.is_empty(), "{text:?}: {:?}", twice.counts);
        }
    }
    for text in [
        r#"{"password":"[PASSWORD]"}"#,
        r#"{"api_key": "[TOKEN]"}"#,
        "db_password=[PASSWORD] and access_token: [REDACTED]",
    ] {
        let redacted = redact_text(text, PrivacyLevel::Strict);
        assert_eq!(redacted.text, text);
        assert!(redacted.counts.is_empty(), "{text:?}");
    }
}

#[test]
fn a_card_that_overlaps_the_one_before_it_is_redacted_whole() {
    let text = "cards 4000 0000 0000 4111 1111 1111 1111 on file";
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        let redacted = redact_text(text, level);
        assert_eq!(redacted.text, "cards [CARD] on file");
        assert_eq!(redacted.counts, [(Kind::Card, 1)].into_iter().collect());
    }
}

#[test]
fn a_jwt_whose_json_starts_with_whitespace_is_redacted() {
    // base64url of { "alg": "HS256", "typ": "JWT" } . {\n  "sub": "123"\n} or {\t"sub":"123"}
    let header = ["eyAiYWxnIjogIkhTMjU2Iiwg", "InR5cCI6ICJKV1QiIH0"].concat();
    let signature = "s".repeat(43);
    for payload in ["ewogICJzdWIiOiAiMTIzIgp9", "ewkic3ViIjoiMTIzIn0"] {
        let text = format!("token {header}.{payload}.{signature} sent");
        let redacted = redact_text(&text, PrivacyLevel::Standard);
        assert_eq!(redacted.text, "token [TOKEN] sent", "{text:?}");
        assert_eq!(kinds(&text, PrivacyLevel::Standard), vec![Kind::Token]);
    }
}

#[test]
fn bearer_and_basic_credentials_and_key_assignments_are_redacted() {
    let opaque = ["abcdef0123", "456789abcdef0123"].concat();
    let basic = ["dXNlcjpw", "YXNzd29yZA=="].concat();
    let cases = [
        (
            format!("Authorization: Bearer {opaque}"),
            "Authorization: [TOKEN]".to_string(),
            Kind::Token,
        ),
        (
            format!("Authorization: Basic {basic}"),
            "Authorization: [TOKEN]".to_string(),
            Kind::Token,
        ),
        (
            format!(r#"{{"headers": {{"Authorization": "Bearer {opaque}"}}}}"#),
            r#"{"headers": {"Authorization": "[TOKEN]"}}"#.to_string(),
            Kind::Token,
        ),
        (
            format!(r#"{{\"access_token\":\"{opaque}\"}}"#),
            r#"{\"access_token\":\"[TOKEN]\"}"#.to_string(),
            Kind::Token,
        ),
        (
            format!("sent with bearer {opaque}"),
            "sent with bearer [TOKEN]".to_string(),
            Kind::Token,
        ),
        (
            format!(r#"{{"api_key":"{opaque}"}}"#),
            r#"{"api_key":"[API_KEY]"}"#.to_string(),
            Kind::ApiKey,
        ),
        (
            format!("GET /v1/items?api_key={opaque}&page=2"),
            "GET /v1/items?api_key=[API_KEY]&page=2".to_string(),
            Kind::ApiKey,
        ),
        (
            format!("curl -H 'x-api-key: {opaque}'"),
            "curl -H 'x-api-key: [API_KEY]'".to_string(),
            Kind::ApiKey,
        ),
        (
            format!("CLIENT_SECRET = '{opaque}'"),
            "CLIENT_SECRET = '[API_KEY]'".to_string(),
            Kind::ApiKey,
        ),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected, kind) in &cases {
            let once = redact_text(text, level);
            assert_eq!(&once.text, expected, "{level:?}: {text:?}");
            assert_eq!(once.counts, [(*kind, 1)].into_iter().collect(), "{text:?}");
            let twice = redact_text(&once.text, level);
            assert_eq!(twice.text, once.text);
            assert!(twice.counts.is_empty(), "{text:?}: {:?}", twice.counts);
        }
    }
    let lookalikes = [
        "the bearer of bad news",
        "a Basic understanding of the api",
        r#"{"max_tokens": 64, "tokens": "812", "api_keys": 3}"#,
        r#"{"authorization": {"type": "oauth2"}}"#,
    ];
    for text in lookalikes {
        assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    }
}

#[test]
fn a_bare_basic_credential_is_redacted_when_it_decodes_to_user_and_password() {
    // base64 of "user:password" and of "user:pass"; "username" has no colon
    let padded = ["dXNlcjpw", "YXNzd29yZA=="].concat();
    let unpadded = ["dXNlcjpw", "YXNz"].concat();
    let cases = [
        (
            format!("curl sent Basic {padded} to the proxy"),
            "curl sent Basic [TOKEN] to the proxy".to_string(),
        ),
        (
            format!("auth=basic {unpadded}"),
            "auth=basic [TOKEN]".to_string(),
        ),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected) in &cases {
            let once = redact_text(text, level);
            assert_eq!(&once.text, expected, "{level:?}: {text:?}");
            assert_eq!(once.counts, [(Kind::Token, 1)].into_iter().collect());
            let twice = redact_text(&once.text, level);
            assert_eq!(twice.text, once.text);
            assert!(twice.counts.is_empty(), "{text:?}: {:?}", twice.counts);
        }
    }
    for text in [
        "a Basic understanding of the api",
        "Basic 101",
        "Basic auth is enabled",
        "Basic dXNlcm5hbWU=",
    ] {
        assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    }
}

#[test]
fn a_short_bearer_credential_with_a_digit_is_redacted() {
    let cases = [
        ("sent bearer abc123defg", "sent bearer [TOKEN]"),
        ("Bearer x9-y8_z7.w6", "Bearer [TOKEN]"),
        ("Bearer abcdefghijklmnopqrstu then", "Bearer [TOKEN] then"),
    ];
    for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
        for (text, expected) in cases {
            let once = redact_text(text, level);
            assert_eq!(once.text, expected, "{level:?}: {text:?}");
            assert_eq!(once.counts, [(Kind::Token, 1)].into_iter().collect());
            let twice = redact_text(&once.text, level);
            assert_eq!(twice.text, once.text);
            assert!(twice.counts.is_empty(), "{text:?}: {:?}", twice.counts);
        }
    }
    for text in [
        "the bearer of bad news",
        "the bearer abcdefghijklm holds no digit",
        "Bearer abc1234",
    ] {
        assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
    }
}

// --- regression 4: accented email addresses ----------------------------------------------

#[test]
fn an_accented_address_is_redacted() {
    let cases = [
        ("write to josé.garcia@example.com", "write to [EMAIL]"),
        ("an Müller.anna@example.de bitte", "an [EMAIL] bitte"),
        ("cc françois@exemple.fr.", "cc [EMAIL]."),
    ];
    for (text, expected) in cases {
        assert_eq!(
            redact_text(text, PrivacyLevel::Strict).text,
            expected,
            "{text:?}"
        );
    }
}

#[test]
fn a_word_before_an_at_sign_without_a_domain_stays() {
    let text = "café@home is not an address";
    assert_eq!(redact_text(text, PrivacyLevel::Strict).text, text);
}

// --- overlaps and placement ----------------------------------------------------------------

#[test]
fn overlapping_spans_fuse_into_one_with_the_secret_kind() {
    // the ADO pattern and the password pattern both reach "Password=..."; one span, one kind
    let text = format!("{} and jane@example.com", ado());
    let hits = spans(&text, PrivacyLevel::Strict);
    assert_eq!(
        hits.iter().map(|h| h.kind).collect::<Vec<_>>(),
        vec![Kind::ConnectionString, Kind::Email]
    );
    for pair in hits.windows(2) {
        assert!(pair[0].end <= pair[1].start, "overlap: {pair:?}");
    }
    // a phone number inside a card number: the card (a secret) wins, one placeholder
    let text = "pay 4111 1111 1111 1111 now";
    let strict = redact_text(text, PrivacyLevel::Strict);
    assert_eq!(strict.text, "pay [CARD] now");
    assert_eq!(strict.counts.len(), 1);
}

#[test]
fn no_detected_span_survives_in_the_output() {
    let corpus = [
        format!("{} {} {}", aws_access(), aws_secret(), github()),
        format!("{} {} {} {}", slack(), slack_hook(), gcp_key(), gcp_token()),
        format!("{}\n{}\n{}\n{}", jwt(), pem(), pg_url(), ado()),
        format!("{} {} password: s3cret!", openai_key(), anthropic_key()),
        "jane@example.com +49 151 23456789 DE89 3704 0044 0532 0130 00 4111 1111 1111 1111"
            .to_string(),
        "josé.garcia@example.com (555) 123-4567 GB82WEST12345698765432 378282246310005".to_string(),
    ];
    for text in corpus {
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let redacted = redact_text(&text, level);
            let hits = spans(&text, level);
            assert!(!hits.is_empty(), "{text:?}");
            // a span that stands for two kinds (an IBAN and the card printed after it, under one
            // `[IBAN]`) counts for each, so a kind counts at least as often as it labels a span
            for span in &hits {
                let labels = hits.iter().filter(|s| s.kind == span.kind).count();
                let counted = redacted.counts.get(&span.kind).copied().unwrap_or(0);
                assert!(counted as usize >= labels, "{level:?}: {text:?}");
            }
            for span in hits {
                let value = &text[span.start..span.end];
                assert!(
                    !redacted.text.contains(value),
                    "{level:?}: {value:?} survived in {:?}",
                    redacted.text
                );
            }
        }
    }
}

#[test]
fn offsets_are_byte_offsets_and_char_aligned() {
    let text = "ünïcode before jane@example.com, then 4111 1111 1111 1111";
    for span in spans(text, PrivacyLevel::Strict) {
        assert!(text.is_char_boundary(span.start));
        assert!(text.is_char_boundary(span.end));
    }
    assert_eq!(
        redact_text(text, PrivacyLevel::Strict).text,
        "ünïcode before [EMAIL], then [CARD]"
    );
}

// --- forms the detectors missed: a percent-encoded `@`, invisible characters, US national
// numbers, an `x` extension -------------------------------------------------------------------

/// The text of each personal span `find_personal` gives.
fn personal_spans(text: &str) -> Vec<(Kind, &str)> {
    find_personal(text)
        .into_iter()
        .map(|s| (s.kind, &text[s.start..s.end]))
        .collect()
}

/// Each text's one personal span is its value, of `kind`, and Strict leaves none of the value.
fn assert_found_whole(kind: Kind, cases: &[(&str, &str)]) {
    for &(text, value) in cases {
        assert_eq!(personal_spans(text), [(kind, value)], "{text:?}");
        assert!(
            !redact_text(text, PrivacyLevel::Strict).text.contains(value),
            "{text:?}"
        );
    }
}

/// Each text holds no personal span, and Strict leaves it as it is.
fn assert_left_alone(texts: &[&str]) {
    for &text in texts {
        assert_eq!(personal_spans(text), [], "{text:?}");
        assert_eq!(
            redact_text(text, PrivacyLevel::Strict).text,
            text,
            "{text:?}"
        );
    }
}

#[test]
fn a_percent_encoded_or_invisibly_split_address_is_found_whole() {
    assert_found_whole(
        Kind::Email,
        &[
            (
                "see https://crm.example.com/c?email=jane.roe%40example.com now",
                "jane.roe%40example.com",
            ),
            (
                "mail fynn.pro\u{AD}be@example.com now",
                "fynn.pro\u{AD}be@example.com",
            ),
            (
                "mail gina\u{200B}.sample@example.com now",
                "gina\u{200B}.sample@example.com",
            ),
        ],
    );
}

#[test]
fn a_us_national_number_an_invisibly_split_number_and_an_x_extension_are_found_whole() {
    let cases = [
        ("Call 202-555-0147 about order 4.", "202-555-0147"),
        ("Call 202 555 0147 today", "202 555 0147"),
        ("Call 202.555.0147.", "202.555.0147"),
        ("call +44 20 7946 0963x45 today", "+44 20 7946 0963x45"),
        (
            "call +44 20 7946 0958 ext. 45 today",
            "+44 20 7946 0958 ext. 45",
        ),
        (
            "call +44 20 7946\u{200B}0965 today",
            "+44 20 7946\u{200B}0965",
        ),
    ];
    for (text, number) in cases {
        assert_eq!(personal_spans(text), [(Kind::Phone, number)], "{text:?}");
    }
    assert!(is_phone_number("+44 20 7946 0963x45"));
}

#[test]
fn a_version_a_date_an_order_number_or_a_price_shaped_like_these_numbers_stays() {
    assert_left_alone(&[
        "Release v202.555.0147 is out",
        "Build 10.555.0147 passed",
        "Dates 2026-12-05 and 05.12.2026",
        "Order INV-202-555-0147 shipped",
        "Order 123-456-7890 shipped",
        "Part 202-555-0147-12 is back",
        "SKU 202.555.0147.5 in stock",
        "Total 1.234.567,89 EUR, 3x45 screws",
        "Price 202.55 EUR x3",
        "Growth was 50%40 points",
    ]);
}

#[test]
fn an_invisible_character_inside_an_addresss_domain_is_found_whole() {
    assert_found_whole(
        Kind::Email,
        &[
            (
                "mail jane@example.\u{200B}com now",
                "jane@example.\u{200B}com",
            ),
            ("mail jane@exam\u{AD}ple.com now", "jane@exam\u{AD}ple.com"),
            (
                "mail jane@\u{2060}example.com now",
                "jane@\u{2060}example.com",
            ),
            (
                "mail jane%40example\u{200C}.com now",
                "jane%40example\u{200C}.com",
            ),
        ],
    );
}

#[test]
fn a_domain_like_text_with_an_invisible_character_that_is_no_address_stays() {
    assert_left_alone(&[
        "see www.example.\u{200B}com today",
        "open report.\u{200B}pdf now",
        "write to jane at example.\u{200B}com",
        "version 1.\u{200B}2.3 is out",
        "the @\u{200B}example.com handle",
    ]);
}

// --- the redactor's gaps: a non-ASCII domain, an invisible character beside a separator ------

#[test]
fn an_address_with_a_non_ascii_domain_is_found_whole() {
    assert_found_whole(
        Kind::Email,
        &[
            (
                "mail jane.roe@bücher.example now",
                "jane.roe@bücher.example",
            ),
            ("an anna@straße.example.de bitte", "anna@straße.example.de"),
            ("write to jane%40bücher.example.", "jane%40bücher.example"),
            ("mail ivan@пример.example now", "ivan@пример.example"),
            (
                "mail jane@bu\u{308}cher.example now",
                "jane@bu\u{308}cher.example",
            ),
            ("mail jane@example.испытание now", "jane@example.испытание"),
        ],
    );
}

#[test]
fn an_at_sign_in_ordinary_text_with_no_domain_after_it_stays() {
    assert_left_alone(&[
        "meet @ noon",
        "user@",
        "ping user@ now",
        "Grüße über@straße heute",
    ]);
}

#[test]
fn a_us_national_number_with_an_invisible_character_beside_a_separator_is_found_whole() {
    assert_found_whole(
        Kind::Phone,
        &[
            ("Call 202-555-\u{200B}0147 today", "202-555-\u{200B}0147"),
            ("Call 202\u{AD}-555-0147 today", "202\u{AD}-555-0147"),
            ("Call 202.\u{2060}555.0147.", "202.\u{2060}555.0147"),
            ("Call 202 555\u{FEFF} 0147 today", "202 555\u{FEFF} 0147"),
        ],
    );
}

#[test]
fn a_date_or_a_version_with_an_invisible_character_beside_a_separator_stays() {
    assert_left_alone(&[
        "Due 2026-12-\u{200B}06 at noon",
        "version 1.2.\u{200B}3 is out",
        "Order INV-202-555-\u{200B}0147 shipped",
        "Dates 05.12.\u{200B}2026 and 05\u{200B}.12.2026",
    ]);
}

#[test]
fn every_phone_pattern_takes_invisible_characters_beside_and_as_a_separator() {
    assert_found_whole(
        Kind::Phone,
        &[
            (
                "Call (202) 555-\u{200B}0147 today.",
                "(202) 555-\u{200B}0147",
            ),
            (
                "Call (202)\u{200B} 555-0147 today.",
                "(202)\u{200B} 555-0147",
            ),
            (
                "Call (202\u{200B}) 555-0147 today.",
                "(202\u{200B}) 555-0147",
            ),
            (
                "Call (\u{200B}202) 555-0147 today.",
                "(\u{200B}202) 555-0147",
            ),
            (
                "Call +1-202-555-\u{200B}0147 today.",
                "+1-202-555-\u{200B}0147",
            ),
            (
                "Call +1\u{200D}-202-555-0147 today.",
                "+1\u{200D}-202-555-0147",
            ),
            (
                "Call +\u{200B}1-202-555-0147 today.",
                "+\u{200B}1-202-555-0147",
            ),
            (
                "Call +44\u{200B} 20 7946 0123 today.",
                "+44\u{200B} 20 7946 0123",
            ),
            (
                "Call +44 \u{FEFF}20 7946 0123 today.",
                "+44 \u{FEFF}20 7946 0123",
            ),
            (
                "Ruf +49 (\u{200B}0)30 23125017 an.",
                "+49 (\u{200B}0)30 23125017",
            ),
            (
                "Ruf 0049 \u{2060}30 23125017 an.",
                "0049 \u{2060}30 23125017",
            ),
            (
                "Call +33\u{AD} 1 99 00 12 34 today.",
                "+33\u{AD} 1 99 00 12 34",
            ),
            ("Ruf 030 \u{200B}23125017 an.", "030 \u{200B}23125017"),
            ("Ruf 030/\u{200C}23125017 an.", "030/\u{200C}23125017"),
            ("Ruf 030\u{200B}23125017 an.", "030\u{200B}23125017"),
            (
                "Call (020)\u{200B} 7946 0123 today.",
                "(020)\u{200B} 7946 0123",
            ),
            (
                "Call (030) \u{200B}23125017 today.",
                "(030) \u{200B}23125017",
            ),
            (
                "Call 202\u{200B}555\u{200B}0147 today.",
                "202\u{200B}555\u{200B}0147",
            ),
        ],
    );
}

#[test]
fn a_joiner_right_after_an_address_or_a_number_does_not_hide_it() {
    assert_found_whole(
        Kind::Email,
        &[
            (
                "Mail jane.roe@bücher.example\u{200D} today.",
                "jane.roe@bücher.example",
            ),
            (
                "Mail jane.roe@example.com\u{200C} today.",
                "jane.roe@example.com",
            ),
            (
                "Mail anna@straße.example.de\u{200D} today.",
                "anna@straße.example.de",
            ),
        ],
    );
    assert_found_whole(
        Kind::Phone,
        &[
            ("Call 202-555-0147\u{200D} today.", "202-555-0147"),
            ("Call 202 555 0147\u{200C} today.", "202 555 0147"),
            ("Call 202-555-0147 x45\u{200C} today.", "202-555-0147 x45"),
            ("Call +44 20 7946 0123\u{200D} today.", "+44 20 7946 0123"),
        ],
    );
}

#[test]
fn a_joiner_after_text_that_is_no_address_or_number_leaves_it_alone() {
    assert_left_alone(&[
        "meet @\u{200D} noon",
        "Due 2026-12-06\u{200D} at noon",
        "version 1.2.3\u{200C} is out",
        "Order INV-202-555-0147\u{200D} shipped",
    ]);
}

#[test]
fn an_invisible_character_inside_a_digit_group_is_found_whole() {
    assert_found_whole(
        Kind::Phone,
        &[
            ("Call 202-555-014\u{200B}7 today.", "202-555-014\u{200B}7"),
            (
                "Call 2\u{200B}02-5\u{200B}55-0\u{200B}147 today.",
                "2\u{200B}02-5\u{200B}55-0\u{200B}147",
            ),
            ("Call 2\u{AD}02-555-0147 today.", "2\u{AD}02-555-0147"),
            ("Ruf (0\u{200B}30) 23125017 an.", "(0\u{200B}30) 23125017"),
            ("Ruf 0\u{200B}30 23125017 an.", "0\u{200B}30 23125017"),
            ("Ruf 030 2312501\u{2060}7 an.", "030 2312501\u{2060}7"),
            (
                "Call +44 20 79\u{FEFF}46 0123 today.",
                "+44 20 79\u{FEFF}46 0123",
            ),
        ],
    );
}

#[test]
fn an_invisible_character_inside_a_date_a_version_or_a_short_number_stays() {
    assert_left_alone(&[
        "Due 2026-1\u{200B}2-06 at noon",
        "version 1.2\u{200B}.3 is out",
        "Order 12\u{200B}3-456-7890 shipped",
        "Room 20\u{200B}2-55 is free",
    ]);
}

#[test]
fn numbers_written_one_after_another_stay_separate_spans() {
    assert_eq!(
        personal_spans("Tel 030 23125017 030 23125018 bitte"),
        [(Kind::Phone, "030 23125017"), (Kind::Phone, "030 23125018")]
    );
    let run = "refs 202-555-0147-202-555-0147-202-555-0147-";
    let spans = find_personal(run);
    assert!(spans.len() >= 2, "{spans:?}");
    for span in spans {
        let digits = run[span.start..span.end]
            .chars()
            .filter(char::is_ascii_digit)
            .count();
        assert!(digits <= 15, "{:?}", &run[span.start..span.end]);
    }
}

/// Bound on redacting 1 MB holding 55,188 phone numbers at Strict. It takes 0.5 s in release and
/// 8.6 s in debug on a 4-vCPU machine; the bound leaves a slower runner room.
const MANY_SPANS_BOUND_MS: u128 = if cfg!(debug_assertions) {
    30_000
} else {
    1_500
};

/// The numbers in the 1 MB text.
const NUMBERS: usize = 55_188;

#[test]
fn a_megabyte_of_phone_numbers_is_redacted_within_its_bound() {
    let number = "202-\u{200B}555-\u{200B}0147 ";
    let text = number.repeat(NUMBERS);
    assert_eq!(text.len(), NUMBERS * number.len());
    let started = std::time::Instant::now();
    let redacted = redact_text(&text, PrivacyLevel::Strict);
    let took = started.elapsed().as_millis();
    // two spans per number, "202-555" and "0147", as each "0147" also starts a match into the next
    // number (the general phone detector's comment in `patterns`); the last number fuses with the
    // "0147" before it
    assert_eq!(redacted.counts.get(&Kind::Phone), Some(&110_374));
    assert_eq!(
        redacted.text,
        "[PHONE]-\u{200B}[PHONE] ".repeat(NUMBERS - 1)
    );
    assert!(
        took <= MANY_SPANS_BOUND_MS,
        "took {took} ms, bound {MANY_SPANS_BOUND_MS} ms"
    );
}

/// Bound on searching a rejected `Basic` value of 5,000 tokens for a credential inside it. It
/// takes 1 ms in release and 25 ms in debug on a 4-vCPU machine; the bound leaves a slower runner
/// room.
const LONG_BASIC_BOUND_MS: u128 = 500;

#[test]
fn a_long_rejected_basic_value_is_searched_within_its_bound() {
    let text = format!("header Basic {} end", "a+".repeat(5_000));
    let started = std::time::Instant::now();
    let redacted = redact_text(&text, PrivacyLevel::Standard);
    let took = started.elapsed().as_millis();
    assert_eq!(redacted.text, text);
    assert!(
        took <= LONG_BASIC_BOUND_MS,
        "took {took} ms, bound {LONG_BASIC_BOUND_MS} ms"
    );
}
