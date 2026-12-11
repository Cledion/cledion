//! Redaction of a JSON value leaf by leaf, so what comes out is still the JSON that went in.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::finders::{is_label, random_runs};
use crate::named::{json_secret, password_name};
use crate::patterns::{is_pass_key, secret_key};
use crate::{is_placeholder, redact_text, Kind, PrivacyLevel};

/// JSON Schema keywords whose value is a value of the property, not a description of it. A
/// `pattern` can spell the value out (`^hunter2$`), so it is masked with them.
const SCHEMA_VALUES: [&str; 5] = ["default", "const", "enum", "examples", "pattern"];

/// JSON Schema keywords (draft 2020-12) whose value is a schema or a list of schemas.
const SUBSCHEMAS: [&str; 14] = [
    "items",
    "prefixItems",
    "additionalProperties",
    "unevaluatedProperties",
    "unevaluatedItems",
    "propertyNames",
    "contains",
    "not",
    "if",
    "then",
    "else",
    "allOf",
    "anyOf",
    "oneOf",
];

/// JSON Schema keywords (draft 2020-12, with OpenAPI's `nullable`) whose value describes the
/// property: kept, its text redacted as text.
const SCHEMA_KEYWORDS: [&str; 29] = [
    "type",
    "title",
    "description",
    "format",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minContains",
    "maxContains",
    "minProperties",
    "maxProperties",
    "required",
    "dependentRequired",
    "contentEncoding",
    "contentMediaType",
    "nullable",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$ref",
    "$comment",
    "$id",
];

/// Redacts every string and key in `value`, masking whatever a secret-named key holds.
pub fn redact_json(value: &mut Value, level: PrivacyLevel) -> BTreeMap<Kind, u32> {
    let mut counts = BTreeMap::new();
    walk(value, level, &mut counts);
    counts
}

fn walk(value: &mut Value, level: PrivacyLevel, counts: &mut BTreeMap<Kind, u32>) {
    match value {
        Value::String(s) => *s = text(s, level, counts),
        Value::Array(items) => {
            // A key-like word in a list labels the item after it, as a command line's
            // `--token <value>` does.
            let mut label: Option<String> = None;
            for item in items {
                let next = item.as_str().and_then(argument_label);
                match &label {
                    Some(l) => under_label(item, l, level, counts),
                    None => walk(item, level, counts),
                }
                label = next;
            }
        }
        Value::Object(map) => object(map, false, level, counts),
        Value::Number(n) => {
            // A number holding a secret becomes its redacted text, a string: fail closed.
            let digits = n.to_string();
            let redacted = text(&digits, level, counts);
            if redacted != digits {
                *value = Value::String(redacted);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

/// An object's entries. `properties` is true for a JSON Schema `properties` object, whose
/// secret-named keys name property definitions rather than hold secrets.
fn object(
    map: &mut Map<String, Value>,
    properties: bool,
    level: PrivacyLevel,
    counts: &mut BTreeMap<Kind, u32>,
) {
    // `{"name": "X-Api-Key", "value": "..."}`: a key-like name labels its sibling value.
    let named = map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("name") || k.eq_ignore_ascii_case("key"))
        .and_then(|(_, v)| v.as_str())
        .filter(|n| key_mask(n).is_some() || is_label(n))
        .map(str::to_string);
    // A model's log-probabilities list the pieces of its answer: a `token` beside a `logprob`
    // (`top_logprobs`, `logProbability`) is one, not a credential.
    let logprobs = map
        .keys()
        .any(|k| k.to_ascii_lowercase().contains("logprob"));
    for (key, mut item) in std::mem::take(map) {
        if let Some(label) = named
            .as_deref()
            .filter(|_| key.eq_ignore_ascii_case("value"))
        {
            under_label(&mut item, label, level, counts);
            map.insert(text(&key, level, counts), item);
            continue;
        }
        // A string under a password-, token- or secret-like name (`api_token`, `app_secret`), or
        // under `pass` when it is no verdict.
        let answer = logprobs && key.eq_ignore_ascii_case("token");
        let named = item
            .as_str()
            .and_then(|s| json_secret(&key, s))
            .filter(|_| !answer);
        match (key_mask(&key), named, &mut item) {
            (Some(how), _, Value::Object(definition)) if properties => {
                schema(definition, how, level, counts)
            }
            (Some(how), _, other) => mask(other, how, level, counts),
            (None, _, Value::Object(inner)) if key == "properties" => {
                object(inner, true, level, counts)
            }
            (None, Some(kind), other) => mask(
                other,
                Mask {
                    kind,
                    numbers: false,
                },
                level,
                counts,
            ),
            (None, None, Value::String(s)) if is_label(&key) => *s = labelled(s, level, counts),
            (None, None, other) => walk(other, level, counts),
        }
        // Two keys that redact to the same text keep the later value: fail closed.
        map.insert(text(&key, level, counts), item);
    }
}

/// A property definition under a secret-named key: its JSON Schema keywords stay, the values it
/// holds are masked, and any other member is data in the secret's context, masked too. Its
/// keys go through the text redactor like every other key.
fn schema(
    definition: &mut Map<String, Value>,
    how: Mask,
    level: PrivacyLevel,
    counts: &mut BTreeMap<Kind, u32>,
) {
    for (keyword, mut item) in std::mem::take(definition) {
        let name = keyword.as_str();
        if SCHEMA_VALUES.contains(&name) {
            mask(&mut item, how, level, counts);
        } else if matches!(name, "properties" | "patternProperties" | "$defs") {
            match &mut item {
                Value::Object(inner) => {
                    definitions(inner, how, name == "properties", level, counts)
                }
                other => mask(other, how, level, counts),
            }
        } else if SUBSCHEMAS.contains(&name) {
            subschema(&mut item, how, level, counts);
        } else if SCHEMA_KEYWORDS.contains(&name) {
            walk(&mut item, level, counts);
        } else {
            mask(&mut item, how, level, counts);
        }
        definition.insert(text(&keyword, level, counts), item);
    }
}

/// The named definitions of a `properties`, `patternProperties` or `$defs` under a secret-named
/// key. A secret-named one follows its own key (under `properties` as a definition, elsewhere
/// masked whole); any other is a definition in the inherited secret's context.
fn definitions(
    map: &mut Map<String, Value>,
    how: Mask,
    properties: bool,
    level: PrivacyLevel,
    counts: &mut BTreeMap<Kind, u32>,
) {
    for (key, mut item) in std::mem::take(map) {
        // A nested key may make the mask stricter, never weaker: a `pass` keeps the secret's.
        let own = key_mask(&key).map(|own| if own.numbers { own } else { how });
        match (own, &mut item) {
            (Some(own), Value::Object(definition)) if properties => {
                schema(definition, own, level, counts)
            }
            (Some(own), other) => mask(other, own, level, counts),
            (None, other) => subschema(other, how, level, counts),
        }
        map.insert(text(&key, level, counts), item);
    }
}

/// A keyword's value that is itself a schema, or a list of schemas, under a secret-named key.
fn subschema(value: &mut Value, how: Mask, level: PrivacyLevel, counts: &mut BTreeMap<Kind, u32>) {
    match value {
        Value::Object(inner) => schema(inner, how, level, counts),
        Value::Array(items) => {
            for item in items {
                subschema(item, how, level, counts);
            }
        }
        Value::Bool(_) => {}
        other => mask(other, how, level, counts),
    }
}

/// What a secret-named key's values become.
#[derive(Clone, Copy)]
struct Mask {
    kind: Kind,
    /// Whether numbers are masked as well as strings.
    numbers: bool,
}

/// How a key's values are masked: every value under a secret-named key, only the strings under
/// `pass` (its numbers and booleans are a grader's) and under a name with a password word in it
/// (`db_pass`, `pw`, `mot_de_passe`: a number there is no password); `None` for any other key.
fn key_mask(key: &str) -> Option<Mask> {
    match secret_key(key) {
        Some(kind) => Some(Mask {
            kind,
            numbers: true,
        }),
        None if is_pass_key(key) || password_name(key) => Some(Mask {
            kind: Kind::Password,
            numbers: false,
        }),
        None => None,
    }
}

/// Replaces every non-empty string that is not exactly a placeholder, and every number when
/// `how.numbers`, at any depth, with the kind's placeholder. Booleans and nulls stay.
fn mask(value: &mut Value, how: Mask, level: PrivacyLevel, counts: &mut BTreeMap<Kind, u32>) {
    match value {
        Value::String(s) if s.is_empty() || is_placeholder(s) => {}
        Value::Number(_) if !how.numbers => {}
        Value::String(_) | Value::Number(_) => {
            *counts.entry(how.kind).or_insert(0) += 1;
            *value = Value::String(how.kind.placeholder().to_string());
        }
        Value::Array(items) => {
            for item in items {
                mask(item, how, level, counts);
            }
        }
        Value::Object(map) => {
            for (key, mut item) in std::mem::take(map) {
                // A grader's numbers stay under `pass`, but not under a secret-named key in it.
                let inner = match key_mask(&key) {
                    Some(own) if own.numbers && !how.numbers => own,
                    _ => how,
                };
                mask(&mut item, inner, level, counts);
                map.insert(text(&key, level, counts), item);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

/// The label a list item names for the item after it: a key-like word, its leading dashes
/// dropped (`--token`, `-password`, `api_key`). A word that holds its own value (`--token=x`) or
/// a space is none.
fn argument_label(item: &str) -> Option<String> {
    let name = item.trim_start_matches('-');
    let plain = !name.is_empty() && name.len() <= 64 && !name.contains(['=', ' ', ':']);
    (plain && (key_mask(name).is_some() || is_label(name))).then(|| name.to_string())
}

/// A value a label names: masked whole when the label names a secret (`password`, `api_key`),
/// else every random-looking value in its texts masked.
fn under_label(
    value: &mut Value,
    label: &str,
    level: PrivacyLevel,
    counts: &mut BTreeMap<Kind, u32>,
) {
    match key_mask(label) {
        Some(how) => mask(value, how, level, counts),
        None => match value.as_str().and_then(|s| json_secret(label, s)) {
            Some(kind) => mask(
                value,
                Mask {
                    kind,
                    numbers: false,
                },
                level,
                counts,
            ),
            None => labelled_value(value, level, counts),
        },
    }
}

fn labelled_value(value: &mut Value, level: PrivacyLevel, counts: &mut BTreeMap<Kind, u32>) {
    match value {
        Value::String(s) => *s = labelled(s, level, counts),
        Value::Array(items) => {
            for item in items {
                labelled_value(item, level, counts);
            }
        }
        Value::Object(map) => {
            for (key, mut item) in std::mem::take(map) {
                labelled_value(&mut item, level, counts);
                map.insert(text(&key, level, counts), item);
            }
        }
        other => walk(other, level, counts),
    }
}

/// The text of a key-like key's value (`"sig": "…"`, `"aws_secret": "…"`): redacted, and every
/// random-looking value in it masked, as a value after a label in text is.
fn labelled(s: &str, level: PrivacyLevel, counts: &mut BTreeMap<Kind, u32>) -> String {
    let redacted = text(s, level, counts);
    let runs = random_runs(&redacted, 0, redacted.len());
    if runs.is_empty() {
        return redacted;
    }
    let mut out = String::with_capacity(redacted.len());
    let mut cursor = 0;
    for (start, end) in runs {
        out.push_str(&redacted[cursor..start]);
        out.push_str(Kind::ApiKey.placeholder());
        *counts.entry(Kind::ApiKey).or_insert(0) += 1;
        cursor = end;
    }
    out.push_str(&redacted[cursor..]);
    out
}

fn text(s: &str, level: PrivacyLevel, counts: &mut BTreeMap<Kind, u32>) -> String {
    let redacted = redact_text(s, level);
    for (kind, n) in redacted.counts {
        *counts.entry(kind).or_insert(0) += n;
    }
    redacted.text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strings_are_redacted_in_place_and_the_structure_is_kept() {
        let mut v = json!({"messages": [
            {"role": "user", "content": "my password: hunter2"},
            {"role": "assistant", "content": "noted"}
        ]});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"messages": [
                {"role": "user", "content": "my [PASSWORD]"},
                {"role": "assistant", "content": "noted"}
            ]})
        );
        assert_eq!(counts, [(Kind::Password, 1)].into_iter().collect());
    }

    #[test]
    fn a_secret_named_key_loses_its_value_whatever_its_type() {
        let mut v = json!({
            "password": 123456,
            "auth": {"db_password": "two words"},
            "properties": {"password": {"type": "string"}},
            "pass": true,
            "pwd": null
        });
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({
                "password": "[PASSWORD]",
                "auth": {"db_password": "[PASSWORD]"},
                "properties": {"password": {"type": "string"}},
                "pass": true,
                "pwd": null
            })
        );
        assert_eq!(counts, [(Kind::Password, 2)].into_iter().collect());
    }

    #[test]
    fn key_and_token_named_keys_lose_their_value() {
        let mut v = json!({"headers": {
            "x-api-key": "k1",
            "DD-APPLICATION-KEY": "k2",
            "Authorization": "Bearer t1",
            "refresh_token": 42,
            "content-type": "application/json"
        }});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"headers": {
                "x-api-key": "[API_KEY]",
                "DD-APPLICATION-KEY": "[API_KEY]",
                "Authorization": "[TOKEN]",
                "refresh_token": "[TOKEN]",
                "content-type": "application/json"
            }})
        );
        assert_eq!(
            counts,
            [(Kind::ApiKey, 2), (Kind::Token, 2)].into_iter().collect()
        );
    }

    #[test]
    fn arrays_and_objects_under_a_secret_key_lose_every_value_inside() {
        let mut v = json!({
            "password": [123456, 654321],
            "api_key": {"value": "k1", "label": ""},
            "access_token": [{"v": "t1", "n": 7}, true, null, ["t2"]]
        });
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({
                "password": ["[PASSWORD]", "[PASSWORD]"],
                "api_key": {"value": "[API_KEY]", "label": ""},
                "access_token": [{"v": "[TOKEN]", "n": "[TOKEN]"}, true, null, ["[TOKEN]"]]
            })
        );
        assert_eq!(
            counts,
            [(Kind::Token, 3), (Kind::ApiKey, 1), (Kind::Password, 2)]
                .into_iter()
                .collect()
        );
        assert!(redact_json(&mut v, PrivacyLevel::Standard).is_empty());
    }

    #[test]
    fn a_schema_definition_keeps_its_keywords_and_loses_its_values() {
        let mut v = json!({"type": "object", "properties": {"password": {
            "type": "string",
            "description": "The account's password",
            "minLength": 8,
            "default": "k1",
            "enum": ["k2", "k3"],
            "examples": [123456]
        }}});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"type": "object", "properties": {"password": {
                "type": "string",
                "description": "The account's password",
                "minLength": 8,
                "default": "[PASSWORD]",
                "enum": ["[PASSWORD]", "[PASSWORD]"],
                "examples": ["[PASSWORD]"]
            }}})
        );
        assert_eq!(counts, [(Kind::Password, 4)].into_iter().collect());

        let mut plain = json!({"properties": {"password": {"type": "string"}}});
        assert!(redact_json(&mut plain, PrivacyLevel::Standard).is_empty());
        assert_eq!(
            plain,
            json!({"properties": {"password": {"type": "string"}}})
        );
    }

    #[test]
    fn data_under_a_secret_property_is_masked_and_only_keywords_keep_their_values() {
        let mut v = json!({"properties": {"password": {"value": [123456, 654321]}}});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"properties": {"password": {"value": ["[PASSWORD]", "[PASSWORD]"]}}})
        );
        assert_eq!(counts, [(Kind::Password, 2)].into_iter().collect());

        let mut nested = json!({"properties": {"api_key": {
            "type": "array",
            "maxItems": 3,
            "items": {"type": "string", "default": "k1", "hint": "k2"},
            "anyOf": [{"const": "k3"}, true]
        }}});
        redact_json(&mut nested, PrivacyLevel::Standard);
        assert_eq!(
            nested,
            json!({"properties": {"api_key": {
                "type": "array",
                "maxItems": 3,
                "items": {"type": "string", "default": "[API_KEY]", "hint": "[API_KEY]"},
                "anyOf": [{"const": "[API_KEY]"}, true]
            }}})
        );
        assert!(redact_json(&mut nested, PrivacyLevel::Standard).is_empty());
    }

    #[test]
    fn a_secret_named_entry_of_defs_or_pattern_properties_under_a_secret_property_is_masked() {
        let mut v = json!({"properties": {"password": {
            "$defs": {"password": {"title": "hunter2", "minimum": 123456}},
            "patternProperties": {"api_key": {"title": "hunter2"}}
        }}});
        redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"properties": {"password": {
                "$defs": {"password": {"title": "[PASSWORD]", "minimum": "[PASSWORD]"}},
                "patternProperties": {"api_key": {"title": "[API_KEY]"}}
            }}})
        );
    }

    #[test]
    fn a_value_below_a_secret_property_is_masked_through_defs_pattern_and_nested_properties() {
        let entry = || json!({"type": "integer", "minLength": 8, "default": 123456});
        let masked = json!({"type": "integer", "minLength": 8, "default": "[PASSWORD]"});
        for keyword in ["$defs", "patternProperties", "properties"] {
            let mut v = json!({"properties": {"password": {keyword: {"entry": entry()}}}});
            let counts = redact_json(&mut v, PrivacyLevel::Standard);
            assert_eq!(
                v,
                json!({"properties": {"password": {keyword: {"entry": masked.clone()}}}}),
                "{keyword}"
            );
            assert_eq!(counts, [(Kind::Password, 1)].into_iter().collect());
        }
        let mut deeper = json!({"properties": {"api_key": {"properties": {"a": {
            "$defs": {"b": {"enum": ["k1"], "type": "string"}}}}}}});
        redact_json(&mut deeper, PrivacyLevel::Standard);
        assert_eq!(
            deeper,
            json!({"properties": {"api_key": {"properties": {"a": {
                "$defs": {"b": {"enum": ["[API_KEY]"], "type": "string"}}}}}}})
        );
    }

    #[test]
    fn a_secret_key_inside_a_pass_keeps_its_numbers_masked() {
        let mut v = json!({
            "properties": {"pass": {"meta": {"password": 123456, "score": 5}}},
            "pass": {"access_token": 42, "score": 5}
        });
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({
                "properties": {"pass": {"meta": {"password": "[PASSWORD]", "score": 5}}},
                "pass": {"access_token": "[TOKEN]", "score": 5}
            })
        );
        assert_eq!(
            counts,
            [(Kind::Token, 1), (Kind::Password, 1)]
                .into_iter()
                .collect()
        );
        let mut grader = json!({"properties": {"pass": {"properties": {"score": {"default": 5}}}}});
        let before = grader.clone();
        assert!(redact_json(&mut grader, PrivacyLevel::Standard).is_empty());
        assert_eq!(grader, before, "a grader's numbers stay");
    }

    #[test]
    fn a_pass_definition_under_a_secret_property_keeps_the_secret_mask() {
        let mut v =
            json!({"properties": {"password": {"properties": {"pass": {"default": 123456}}}}});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"properties": {"password": {"properties": {"pass": {"default": "[PASSWORD]"}}}}})
        );
        assert_eq!(counts, [(Kind::Password, 1)].into_iter().collect());

        let mut keywords = json!({"properties": {"password": {"properties": {"pass": {
            "type": "integer", "minLength": 6, "default": 123456}}}}});
        redact_json(&mut keywords, PrivacyLevel::Standard);
        assert_eq!(
            keywords,
            json!({"properties": {"password": {"properties": {"pass": {
                "type": "integer", "minLength": 6, "default": "[PASSWORD]"}}}}})
        );

        for grader in [
            json!({"pass": 5}),
            json!({"properties": {"pass": {"default": 5}}}),
            json!({"properties": {"pass": {"properties": {"score": {"default": 5}}}}}),
        ] {
            let mut v = grader.clone();
            assert!(redact_json(&mut v, PrivacyLevel::Standard).is_empty());
            assert_eq!(v, grader, "a grader's numbers stay");
        }
    }

    #[test]
    fn keys_inside_a_schema_definition_go_through_the_text_redactor() {
        let mut v = json!({"type": "object", "properties": {"password": {
            "type": "string",
            "db_password=hunter2": true
        }}});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"type": "object", "properties": {"password": {
                "type": "string",
                "db_password=[PASSWORD]": true
            }}})
        );
        assert_eq!(counts, [(Kind::Password, 1)].into_iter().collect());

        let mut plain = json!({"properties": {"password": {
            "type": "string",
            "description": "At least 12 characters",
            "minLength": 12,
            "required": ["user"]
        }}});
        let before = plain.clone();
        assert!(redact_json(&mut plain, PrivacyLevel::Standard).is_empty());
        assert_eq!(plain, before, "keywords and their values stay");
    }

    #[test]
    fn a_pass_key_loses_its_strings_and_keeps_a_verdict_or_a_score() {
        let mut v = json!({"results": [
            {"pass": "k1"},
            {"PASS": ["k2", 5]},
            {"pass": true, "score": 5},
            {"pass": 5},
            {"pass": ""}
        ]});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(
            v,
            json!({"results": [
                {"pass": "[PASSWORD]"},
                {"PASS": ["[PASSWORD]", 5]},
                {"pass": true, "score": 5},
                {"pass": 5},
                {"pass": ""}
            ]})
        );
        assert_eq!(counts, [(Kind::Password, 2)].into_iter().collect());
        assert!(redact_json(&mut v, PrivacyLevel::Standard).is_empty());
    }

    #[test]
    fn only_an_exact_placeholder_keeps_its_place_under_a_secret_key() {
        let mut v = json!({"api_key": "[abc123", "password": "[PASSWORD]"});
        let counts = redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(v, json!({"api_key": "[API_KEY]", "password": "[PASSWORD]"}));
        assert_eq!(counts, [(Kind::ApiKey, 1)].into_iter().collect());
        assert!(redact_json(&mut v, PrivacyLevel::Standard).is_empty());
    }

    #[test]
    fn keys_are_redacted_too_and_a_second_pass_changes_nothing() {
        let mut v = json!({"anna@example.com": "write to bob@example.com"});
        redact_json(&mut v, PrivacyLevel::Standard);
        assert_eq!(v, json!({"anna@example.com": "write to bob@example.com"}));
        let counts = redact_json(&mut v, PrivacyLevel::Strict);
        assert_eq!(v, json!({"[EMAIL]": "write to [EMAIL]"}));
        assert_eq!(counts, [(Kind::Email, 2)].into_iter().collect());
        assert!(redact_json(&mut v, PrivacyLevel::Strict).is_empty());
    }

    #[test]
    fn a_literal_secret_in_a_secret_property_s_pattern_is_masked_and_its_prose_is_redacted_as_text()
    {
        let mut v = json!({"type": "object", "properties": {"password": {
            "type": "string",
            "pattern": "^hunter2$",
            "description": "The account's password; the old one was password: hunter2",
            "$comment": "Checked at login."
        }}});
        redact_json(&mut v, PrivacyLevel::Standard);
        let p = &v["properties"]["password"];
        assert_eq!(p["pattern"], "[PASSWORD]");
        assert_eq!(
            p["description"],
            "The account's password; the old one was [PASSWORD]"
        );
        assert_eq!(p["$comment"], "Checked at login.");
        assert_eq!(p["type"], "string");
        assert!(!v.to_string().contains("hunter2"), "{v}");

        let mut plain = json!({"properties": {"zip": {"type": "string", "pattern": "^[0-9]{5}$"}}});
        let before = plain.clone();
        redact_json(&mut plain, PrivacyLevel::Standard);
        assert_eq!(plain, before, "a pattern under any other property stays");
    }

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn a_card_written_as_a_json_number_is_redacted() {
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let mut v = parsed(r#"{"card": 4111111111111111, "n": [-4111111111111111]}"#);
            let counts = redact_json(&mut v, level);
            assert_eq!(v, json!({"card": "[CARD]", "n": ["-[CARD]"]}), "{level:?}");
            assert_eq!(counts, [(Kind::Card, 2)].into_iter().collect(), "{level:?}");
            assert!(redact_json(&mut v, level).is_empty(), "{level:?}");
        }
    }

    #[test]
    fn a_solid_number_holding_a_card_is_redacted_whole() {
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let mut v = parsed(r#"{"id": 12345411111111111111}"#);
            let counts = redact_json(&mut v, level);
            assert_eq!(v, json!({"id": "[CARD]"}), "{level:?}");
            assert_eq!(counts, [(Kind::Card, 1)].into_iter().collect(), "{level:?}");
        }
    }

    #[test]
    fn a_card_written_as_a_json_float_is_redacted() {
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let mut v = parsed(r#"{"total": 4111111111111111.0}"#);
            let counts = redact_json(&mut v, level);
            let total = v["total"].as_str().unwrap_or_default();
            assert!(total.contains("[CARD]"), "{level:?}: {v}");
            assert!(!total.contains("4111"), "{level:?}: {v}");
            assert_eq!(counts, [(Kind::Card, 1)].into_iter().collect(), "{level:?}");
        }
    }

    #[test]
    fn numbers_holding_no_secret_stay_numbers() {
        let source = r#"{"input_tokens": 812, "price": 19.99, "ts_ms": 1733600000000,
            "delta": -42, "avogadro": 6.02e23, "tiny": 1.5e-7, "zero": 0}"#;
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let mut v = parsed(source);
            let before = v.clone();
            assert!(redact_json(&mut v, level).is_empty(), "{level:?}");
            assert_eq!(v, before, "{level:?}");
            assert!(v.as_object().unwrap().values().all(Value::is_number));
        }
    }
}
