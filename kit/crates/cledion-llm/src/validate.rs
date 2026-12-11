//! Light structural check of a model answer against its JSON Schema:
//! `type`, `required` and `properties` (recursively through objects and array
//! `items`). Errors carry a JSON pointer built from schema keys and array
//! indices only, never values.

use serde_json::Value;

use crate::LlmError;

/// Parse the model's text output as JSON, tolerating surrounding whitespace
/// and one surrounding Markdown code fence.
pub(crate) fn parse_output(text: &str) -> Result<Value, LlmError> {
    let t = text.trim();
    let t = unfenced(t).unwrap_or(t);
    serde_json::from_str(t).map_err(|_| LlmError::Decode)
}

/// The text inside one Markdown code fence (```` ``` ```` or `~~~`) around the whole of `t`, if
/// there is one. The opening fence may name a language in any case (`json`, `JSON`): the JSON
/// starts at the first bracket after it.
fn unfenced(t: &str) -> Option<&str> {
    let fence = ["```", "~~~"].into_iter().find(|f| t.starts_with(f))?;
    let inner = t.strip_prefix(fence)?.strip_suffix(fence)?;
    let start = inner.find(['{', '['])?;
    let info = &inner[..start];
    info.chars()
        .all(|c| c.is_ascii_alphanumeric() || c.is_whitespace() || c == '-' || c == '_')
        .then(|| inner[start..].trim())
}

/// Check `value` against `schema`.
pub(crate) fn validate(schema: &Value, value: &Value) -> Result<(), LlmError> {
    check(schema, value, "")
}

fn check(schema: &Value, value: &Value, path: &str) -> Result<(), LlmError> {
    let invalid = || {
        LlmError::SchemaInvalid(if path.is_empty() {
            "/".to_owned()
        } else {
            path.to_owned()
        })
    };

    if let Some(ty) = schema.get("type") {
        let ok = match ty {
            Value::String(t) => type_matches(t, value),
            Value::Array(ts) => ts
                .iter()
                .filter_map(Value::as_str)
                .any(|t| type_matches(t, value)),
            _ => true,
        };
        if !ok {
            return Err(invalid());
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !allowed.contains(value) {
            return Err(invalid());
        }
    }

    match value {
        Value::Object(map) => {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for key in required.iter().filter_map(Value::as_str) {
                    if !map.contains_key(key) {
                        return Err(LlmError::SchemaInvalid(child(path, key)));
                    }
                }
            }
            if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                for (key, sub) in props {
                    if let Some(v) = map.get(key) {
                        check(sub, v, &child(path, key))?;
                    }
                }
            }
        }
        Value::Array(items) => {
            if let Some(item_schema) = schema.get("items").filter(|s| s.is_object()) {
                for (i, v) in items.iter().enumerate() {
                    check(item_schema, v, &child(path, &i.to_string()))?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().is_some_and(|f| f.fract() == 0.0),
        _ => true,
    }
}

fn child(path: &str, key: &str) -> String {
    let escaped = key.replace('~', "~0").replace('/', "~1");
    format!("{path}/{escaped}")
}
