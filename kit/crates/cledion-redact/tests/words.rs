//! OCR words through the detectors: the earlier Python's behaviour
//! for Windows-style lines: a wrapped IBAN, a cut token, unsure IBAN and card
//! shapes, a low-confidence fragment, personal data only at Strict.

use cledion_redact::{find_in_words, Kind, PrivacyLevel, Word, WordHit};

/// Words laid out left to right on `line` (y = line * 20), 10 px per character.
fn line(line: usize, texts: &[&str]) -> Vec<Word> {
    let mut x = 0.0;
    texts
        .iter()
        .map(|t| {
            let w = 10.0 * t.chars().count() as f32;
            let word = Word {
                text: (*t).to_string(),
                x,
                y: 20.0 * line as f32,
                w,
                h: 12.0,
                confidence: 0.95,
            };
            x += w + 10.0;
            word
        })
        .collect()
}

fn page(lines: &[&[&str]]) -> Vec<Word> {
    lines
        .iter()
        .enumerate()
        .flat_map(|(n, texts)| line(n, texts))
        .collect()
}

fn kinds(hits: &[WordHit]) -> Vec<Kind> {
    hits.iter().map(|h| h.kind).collect()
}

fn hit(hits: &[WordHit], kind: Kind) -> &WordHit {
    hits.iter()
        .find(|h| h.kind == kind)
        .unwrap_or_else(|| panic!("no {kind:?} in {hits:?}"))
}

#[test]
fn an_iban_on_one_line_covers_its_words_only() {
    let words = page(&[&[
        "IBAN", "DE89", "3704", "0044", "0532", "0130", "00", "BIC", "COBA",
    ]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    assert_eq!(kinds(&hits), vec![Kind::Iban]);
    assert_eq!(hits[0].indices, vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn an_iban_wrapped_onto_the_next_line_spans_both_lines() {
    let words = page(&[
        &["Beneficiary", "IBAN", "DE89", "3704", "0044"],
        &["0532", "0130", "00", "amount", "due"],
    ]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    let iban = hit(&hits, Kind::Iban);
    assert_eq!(iban.indices, vec![2, 3, 4, 5, 6, 7]);
    assert!(!hits.iter().any(|h| h.kind == Kind::Unsure), "{hits:?}");
}

#[test]
fn digits_right_after_a_wrapped_iban_are_blurred_too() {
    // the IBAN shape runs on past the hit into "12.50": the hit may be only the first groups
    // of a misread IBAN that passed the check by chance, so the rest is unsure (fail closed)
    let words = page(&[
        &["Beneficiary", "IBAN", "DE89", "3704", "0044"],
        &["0532", "0130", "00", "amount", "12.50"],
    ]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    assert_eq!(hit(&hits, Kind::Iban).indices, vec![2, 3, 4, 5, 6, 7]);
    assert_eq!(
        hit(&hits, Kind::Unsure).indices,
        vec![2, 3, 4, 5, 6, 7, 8, 9]
    );
}

#[test]
fn an_iban_wrapped_across_two_words_mid_group() {
    // "DE89 3704 0044 05" | "32 0130 00": the join without a space reads the cut group
    let words = page(&[&["IBAN", "DE89370400440532"], &["013000", "merci"]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    let iban = hit(&hits, Kind::Iban);
    assert_eq!(iban.indices, vec![1, 2]);
}

#[test]
fn a_card_wrapped_onto_the_next_line_is_one_hit() {
    let words = page(&[&["Card", "4111", "1111"], &["1111", "1111", "exp", "12/28"]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    let card = hit(&hits, Kind::Card);
    assert_eq!(card.indices, vec![1, 2, 3, 4]);
}

#[test]
fn a_key_block_over_many_lines_is_found_whole() {
    let words = page(&[
        &["-----BEGIN", "PRIVATE", "KEY-----"],
        &["MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"],
        &["7Vn5xK2pL9mQ3rT8wYz1aB4cD6eF0gH2iJ5kL7mN9oP1qR3sT5u"],
        &["-----END", "PRIVATE", "KEY-----"],
    ]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    // the unterminated head alone is a hit too (fail closed); the block over all lines is one
    let all: Vec<usize> = (0..words.len()).collect();
    assert!(hits.iter().all(|h| h.kind == Kind::PrivateKey), "{hits:?}");
    assert!(hits.iter().any(|h| h.indices == all), "{hits:?}");
}

#[test]
fn an_iban_shape_that_fails_its_check_is_unsure() {
    // one misread digit: no valid IBAN, still blurred (fail closed)
    let words = page(&[&["IBAN", "DE89", "3704", "0044", "0532", "0130", "02", "€12"]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    assert_eq!(kinds(&hits), vec![Kind::Unsure], "{hits:?}");
    assert_eq!(hits[0].indices, vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn a_card_inside_a_misread_iban_does_not_settle_it() {
    // "3704 ... 01" happens to be Luhn-valid: a card hit, and the IBAN shape around it is
    // still unsure (only an IBAN hit settles IBAN-shaped text); the greedy shape takes the
    // letters after it along, as the earlier Python redaction does
    let words = page(&[&["IBAN", "DE89", "3704", "0044", "0532", "0130", "01", "BIC"]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    assert_eq!(kinds(&hits), vec![Kind::Card, Kind::Unsure], "{hits:?}");
    assert_eq!(hits[0].indices, vec![2, 3, 4, 5, 6]);
    assert_eq!(hits[1].indices, vec![1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn a_card_shape_that_fails_luhn_is_unsure() {
    let words = page(&[&["card", "4111", "1111", "1111", "1112", "paid"]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    assert_eq!(kinds(&hits), vec![Kind::Unsure]);
    assert_eq!(hits[0].indices, vec![1, 2, 3, 4]);
}

#[test]
fn table_figures_and_years_are_not_unsure_cards() {
    let words = page(&[
        &["2021", "2022", "2023", "2024"],
        &["revenue", "100", "200", "300"],
        &["order", "12345678", "total", "1,234.56"],
    ]);
    let hits = find_in_words(&words, PrivacyLevel::Strict);
    assert!(hits.is_empty(), "{hits:?}");
}

#[test]
fn a_low_confidence_fragment_is_unsure() {
    // no shape catches "3704-0044-0532" (12 digits): only the confidence rule does
    let mut words = page(&[&[
        "ref",
        "3704-0044-0532",
        "ok",
        "AKIAZ7Q2Z7Q2",
        "sk-ant-api03",
    ]]);
    for word in &mut words {
        word.confidence = 0.3;
    }
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    let unsure: Vec<&WordHit> = hits.iter().filter(|h| h.kind == Kind::Unsure).collect();
    let covered: Vec<usize> = unsure.iter().flat_map(|h| h.indices.clone()).collect();
    assert!(covered.contains(&1), "{hits:?}");
    assert!(covered.contains(&3), "{hits:?}");
    assert!(covered.contains(&4), "{hits:?}");
    assert!(!covered.contains(&0) && !covered.contains(&2), "{hits:?}");
}

#[test]
fn a_confident_fragment_is_judged_by_shape_only() {
    let words = page(&[&[
        "ref",
        "3704-0044-0532",
        "AKIAZ7Q2Z7Q2",
        "DE89370400440532",
        "€5",
    ]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    // confident words: the 12-digit run and the key-like word stay; "DE89370400440532" is
    // IBAN-shaped and fails the check, so it is unsure by shape
    assert_eq!(kinds(&hits), vec![Kind::Unsure], "{hits:?}");
    assert_eq!(hits[0].indices, vec![3]);
}

#[test]
fn a_sure_hit_is_not_doubled_by_the_confidence_rule() {
    let mut words = page(&[&["card", "4111111111111111"]]);
    words[1].confidence = 0.1;
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    assert_eq!(kinds(&hits), vec![Kind::Card]);
}

#[test]
fn personal_data_only_at_strict() {
    let words = page(&[&["mail", "jane@example.com", "tel", "+49", "151", "23456789"]]);
    assert!(find_in_words(&words, PrivacyLevel::Standard).is_empty());
    let hits = find_in_words(&words, PrivacyLevel::Strict);
    assert_eq!(kinds(&hits), vec![Kind::Email, Kind::Phone]);
    assert_eq!(hits[0].indices, vec![1]);
    assert_eq!(hits[1].indices, vec![3, 4, 5]);
}

#[test]
fn lines_group_by_vertical_overlap_not_by_input_order() {
    // the second line's words come first in the input, and a baseline wobbles a few pixels
    let mut words = page(&[&["0532", "0130", "00"], &["IBAN", "DE89", "3704", "0044"]]);
    words[0].y = 22.0;
    words[1].y = 18.0;
    words[2].y = 20.0;
    for word in &mut words[3..] {
        word.y = 1.0;
    }
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    let iban = hit(&hits, Kind::Iban);
    assert_eq!(iban.indices, vec![0, 1, 2, 4, 5, 6]);
}

#[test]
fn no_words_no_hits() {
    assert!(find_in_words(&[], PrivacyLevel::Strict).is_empty());
}

#[test]
fn hits_carry_indices_never_text() {
    let words = page(&[&["DE89", "3704", "0044", "0532", "0130", "00"]]);
    let hits = find_in_words(&words, PrivacyLevel::Standard);
    let json = serde_json::to_string(&hits).unwrap();
    assert_eq!(json, r#"[{"indices":[0,1,2,3,4,5],"kind":"IBAN"}]"#);
}
