//! Answers and output fields as trace test set 1.0 writes them.
//!
//! - Every answer is the parsed JSON value. For a process whose answer is JSON, an output the
//!   source recorded as JSON text is parsed once more. A label or text reply stays its
//!   string.
//! - A step that calls a tool answers `{"tool_calls": [{"id", "name", "arguments"}]}`, the
//!   arguments a parsed object, whatever the source's shape (OpenAI `tool_calls`, Anthropic
//!   `tool_use` blocks, Gemini `functionCall` parts).
//! - A history's messages carry `tool_calls` (the calls an assistant asked for) and
//!   `tool_call_id` (the call a tool's result answers); an Anthropic `tool_result` block becomes
//!   a message of its own with role `tool`.
//! - The output fields say where the score kit reads each field of an answer, from the card's
//!   fields and checked against the references: a field no reference holds is left out.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// One output field of the manifest.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputField {
    pub name: String,
    /// text · name · number · money · date · choice · quote
    #[serde(rename = "type")]
    pub kind: String,
    pub many: bool,
    pub choices: Option<Vec<String>>,
    /// JSON Pointer to the value in an answer; empty when the whole answer is the value.
    pub path: String,
    pub item_path: Option<String>,
    pub key: bool,
    /// string · number · integer · boolean
    pub json_type: Option<String>,
    pub nullable: Option<bool>,
}

/// One field of the card's output: its name and kind (text, name, number, date, boolean,
/// choice, quote, list, object), and where the card says it sits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardOutputField {
    pub name: String,
    pub kind: String,
    /// A JSON Pointer into the answer (or to the list, with `item`); None: `/<name>`.
    pub path: Option<String>,
    /// Where the field sits in each item of the list at `path`.
    pub item: Option<String>,
    /// Whether the field identifies a list item.
    pub key: bool,
}

/// Most distinct values a field may show and still be read as a choice.
const MAX_CHOICES: usize = 40;

// ---------------------------------------------------------------------------------------------
// Tool calls

fn arguments(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Object(o)) => Value::Object(o.clone()),
        Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
            Ok(Value::Object(o)) => Value::Object(o),
            _ if s.trim().is_empty() => json!({}),
            // Arguments that are not a JSON object are kept as recorded, under one member.
            _ => json!({ "raw": s }),
        },
        Some(Value::Null) | None => json!({}),
        Some(other) => json!({ "raw": other }),
    }
}

fn id_of(v: Option<&Value>) -> Value {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Value::String(s.clone()),
        Some(Value::Number(n)) => Value::String(n.to_string()),
        _ => Value::Null,
    }
}

/// One call in any source's shape, as `{id, name, arguments}`.
fn tool_call(c: &Value) -> Option<Value> {
    // OpenAI: {id, type: function, function: {name, arguments}}.
    if let Some(f) = c.get("function").filter(|f| f.is_object()) {
        let name = f.get("name")?.as_str()?;
        return Some(json!({"id": id_of(c.get("id")), "name": name,
            "arguments": arguments(f.get("arguments"))}));
    }
    // Anthropic and Converse: {type: tool_use, id, name, input} or {toolUse: {...}}.
    if let Some(u) = c.get("toolUse") {
        return tool_call(&json!({"type": "tool_use", "id": u.get("toolUseId"),
            "name": u.get("name"), "input": u.get("input")}));
    }
    if c.get("type").and_then(Value::as_str) == Some("tool_use") {
        let name = c.get("name")?.as_str()?;
        return Some(json!({"id": id_of(c.get("id")), "name": name,
            "arguments": arguments(c.get("input"))}));
    }
    // Gemini: {functionCall: {name, args}}.
    if let Some(f) = c.get("functionCall") {
        let name = f.get("name")?.as_str()?;
        return Some(json!({"id": id_of(f.get("id")), "name": name,
            "arguments": arguments(f.get("args"))}));
    }
    // Already ours: {id, name, arguments}.
    let name = c.get("name")?.as_str()?;
    c.get("arguments")?;
    Some(json!({"id": id_of(c.get("id")), "name": name,
        "arguments": arguments(c.get("arguments"))}))
}

fn is_call_block(b: &Value) -> bool {
    b.get("type").and_then(Value::as_str) == Some("tool_use")
        || b.get("toolUse").is_some()
        || b.get("functionCall").is_some()
}

/// The tool calls an output or a message's content holds, if it holds any.
fn tool_calls_in(v: &Value) -> Option<Vec<Value>> {
    match v {
        Value::Object(o) => {
            let calls = o.get("tool_calls").and_then(Value::as_array)?;
            let out: Vec<Value> = calls.iter().filter_map(tool_call).collect();
            (!out.is_empty()).then_some(out)
        }
        Value::Array(items) if !items.is_empty() => {
            let openai = items
                .iter()
                .all(|c| c.get("function").is_some_and(Value::is_object));
            let blocks = items.iter().any(is_call_block);
            if !openai && !blocks {
                return None;
            }
            let out: Vec<Value> = items
                .iter()
                .filter(|c| openai || is_call_block(c))
                .filter_map(tool_call)
                .collect();
            (!out.is_empty()).then_some(out)
        }
        _ => None,
    }
}

/// The answer as the test set writes it: a tool step's calls, JSON text parsed for a JSON
/// process, anything else as recorded.
pub fn answer(output: Value, output_kind: &str) -> Value {
    if let Some(calls) = tool_calls_in(&output) {
        return json!({ "tool_calls": calls });
    }
    if output_kind == "json" {
        if let Value::String(s) = &output {
            if let Ok(v @ (Value::Object(_) | Value::Array(_))) =
                serde_json::from_str::<Value>(s.trim())
            {
                return answer(v, output_kind);
            }
        }
    }
    output
}

// ---------------------------------------------------------------------------------------------
// Messages

fn text_blocks(blocks: &[Value]) -> Value {
    let texts: Vec<&str> = blocks
        .iter()
        .filter_map(|b| match b {
            Value::String(s) => Some(s.as_str()),
            Value::Object(o) => o.get("text").and_then(Value::as_str),
            _ => None,
        })
        .collect();
    if texts.is_empty() {
        Value::Null
    } else {
        Value::String(texts.join("\n"))
    }
}

fn tool_result_content(b: &Value) -> Value {
    match b.get("content") {
        Some(Value::Array(a)) => {
            let t = text_blocks(a);
            if t.is_null() {
                Value::Array(a.clone())
            } else {
                t
            }
        }
        Some(Value::String(s)) => {
            serde_json::from_str::<Value>(s).unwrap_or_else(|_| Value::String(s.clone()))
        }
        Some(v) => v.clone(),
        None => Value::Null,
    }
}

/// The case's messages from one stored message: its role, content and origin, its tool calls
/// and the call it answers. Anthropic `tool_result` blocks each become a `tool` message.
pub fn case_messages(role: &str, content: Value, stored: &Value) -> Vec<Value> {
    let origin = crate::testset::origin_of;
    let mut calls: Option<Vec<Value>> = stored
        .get("tool_calls")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(tool_call).collect::<Vec<_>>())
        .filter(|a| !a.is_empty());
    let call_id = id_of(stored.get("tool_call_id"));
    let mut out = Vec::new();
    let mut content = content;
    if let Value::Array(blocks) = &content {
        let results: Vec<&Value> = blocks
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
            .collect();
        let has_calls = blocks.iter().any(is_call_block);
        if !results.is_empty() || has_calls {
            if has_calls {
                let found: Vec<Value> = blocks
                    .iter()
                    .filter(|b| is_call_block(b))
                    .filter_map(tool_call)
                    .collect();
                calls.get_or_insert_with(Vec::new).extend(found);
            }
            for r in &results {
                out.push(json!({"role": "tool", "content": tool_result_content(r),
                    "origin": origin("tool"), "tool_calls": null,
                    "tool_call_id": id_of(r.get("tool_use_id"))}));
            }
            let rest: Vec<Value> = blocks
                .iter()
                .filter(|b| {
                    !is_call_block(b)
                        && b.get("type").and_then(Value::as_str) != Some("tool_result")
                })
                .cloned()
                .collect();
            content = text_blocks(&rest);
            if content.is_null() && calls.is_none() {
                return out;
            }
        }
    }
    let own = json!({"role": role, "content": content, "origin": origin(role),
        "tool_calls": calls, "tool_call_id": call_id});
    // A tool result's own message comes after the text the person wrote with it.
    out.insert(0, own);
    out
}

// ---------------------------------------------------------------------------------------------
// Output fields

/// A field name as a code: ASCII letters, digits, `.`, `_`, `-`, starting with a letter or
/// digit, 64 at most.
fn code(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while s.starts_with(['.', '_', '-']) {
        s.remove(0);
    }
    if s.is_empty() {
        s = "field".into();
    }
    s.chars().take(64).collect()
}

fn pointer_part(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// How the score kit reads one value: a string as it is, true and false, a number written back
/// as JSON; anything else is no value.
fn read(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(match n.as_i64() {
            Some(i) => i.to_string(),
            None => n.as_f64().map(|f| format!("{f:?}")).unwrap_or_default(),
        }),
        _ => None,
    }
}

fn json_type_of(values: &[&Value]) -> Option<String> {
    let mut kinds = BTreeSet::new();
    for v in values {
        kinds.insert(match v {
            Value::String(_) => "string",
            Value::Bool(_) => "boolean",
            Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
            Value::Number(_) => "number",
            _ => return None,
        });
    }
    if kinds.len() == 2 && kinds.contains("integer") && kinds.contains("number") {
        return Some("number".into());
    }
    (kinds.len() == 1).then(|| kinds.into_iter().next().unwrap_or_default().to_string())
}

#[derive(Default)]
struct Draft {
    name: String,
    kind: &'static str,
    many: bool,
    path: String,
    item_path: Option<String>,
    key: bool,
}

/// The values a draft reads in one answer: `None` when the answer does not hold the field at
/// all, `Some(values)` (maybe empty) when it does (a null holds it too).
fn values_in<'a>(d: &Draft, a: &'a Value) -> Option<(Vec<&'a Value>, bool)> {
    let at = if d.path.is_empty() {
        Some(a)
    } else {
        a.pointer(&d.path)
    };
    match (at, d.many) {
        (None, _) => None,
        (Some(Value::Null), _) => Some((Vec::new(), true)),
        (Some(v), false) => read(v).map(|_| (vec![v], false)),
        (Some(Value::Array(items)), true) => {
            let vals: Vec<&Value> = items
                .iter()
                .filter_map(|it| match &d.item_path {
                    Some(p) => it.pointer(p),
                    None => Some(it),
                })
                .filter(|v| read(v).is_some())
                .collect();
            if !items.is_empty() && vals.is_empty() {
                None
            } else {
                Some((vals, false))
            }
        }
        (Some(_), true) => None,
    }
}

fn finish(d: Draft, answers: &[&Value]) -> Option<OutputField> {
    let mut values = Vec::new();
    let mut nullable = false;
    let mut holders = 0;
    for a in answers {
        match values_in(&d, a) {
            Some((vals, was_null)) => {
                holders += 1;
                nullable |= was_null;
                values.extend(vals);
            }
            None => nullable = true,
        }
    }
    // A field is held when some answer gives it a value (or an empty list of values).
    if holders == 0 || (values.is_empty() && !d.many) {
        return None;
    }
    let json_type = json_type_of(&values);
    let mut kind = d.kind;
    let mut choices = None;
    if kind == "choice" {
        let set: BTreeSet<String> = values
            .iter()
            .filter_map(|v| read(v))
            .filter(|s| !s.trim().is_empty() && !s.contains('\n'))
            .collect();
        if set.is_empty() || set.len() > MAX_CHOICES {
            kind = "text";
        } else {
            choices = Some(set.into_iter().collect());
        }
    }
    if kind == "text"
        && json_type
            .as_deref()
            .is_some_and(|t| t == "integer" || t == "number")
    {
        kind = "number";
    }
    Some(OutputField {
        name: d.name,
        kind: kind.into(),
        many: d.many,
        choices,
        path: d.path,
        key: d.key && d.many && d.item_path.is_some(),
        item_path: d.item_path,
        json_type,
        nullable: Some(nullable),
    })
}

fn scalar_kind(card_kind: &str) -> &'static str {
    match card_kind {
        "number" => "number",
        "date" => "date",
        "name" => "name",
        "quote" => "quote",
        "boolean" | "choice" => "choice",
        _ => "text",
    }
}

/// The scalar members seen in the objects at one path, in name order.
fn members_at(answers: &[&Value], path: &str, in_list: bool) -> Vec<String> {
    let mut seen = Vec::new();
    for a in answers {
        let objects: Vec<&Map<String, Value>> = match a.pointer(path) {
            Some(Value::Array(items)) if in_list => {
                items.iter().filter_map(Value::as_object).collect()
            }
            Some(Value::Object(o)) if !in_list => vec![o],
            _ => continue,
        };
        for o in objects {
            for (k, v) in o {
                if read(v).is_some() && !seen.contains(k) {
                    seen.push(k.clone());
                }
            }
        }
    }
    seen
}

/// A card's path as a JSON Pointer: as written when it starts with `/`, else one member.
fn as_pointer(p: &str) -> String {
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{}", pointer_part(p))
    }
}

fn drafts_for(field: &CardOutputField, answers: &[&Value]) -> Vec<Draft> {
    let path = as_pointer(field.path.as_deref().unwrap_or(&field.name));
    let name = code(&field.name);
    if let Some(item) = &field.item {
        return vec![Draft {
            name,
            kind: scalar_kind(&field.kind),
            many: true,
            path,
            item_path: Some(as_pointer(item)),
            key: field.key,
        }];
    }
    match field.kind.as_str() {
        "list" => {
            let members = members_at(answers, &path, true);
            if members.is_empty() {
                return vec![Draft {
                    name,
                    kind: "text",
                    many: true,
                    path,
                    item_path: None,
                    key: false,
                }];
            }
            members
                .iter()
                .map(|m| Draft {
                    name: code(&format!("{}.{m}", field.name)),
                    kind: "text",
                    many: true,
                    path: path.clone(),
                    item_path: Some(format!("/{}", pointer_part(m))),
                    key: false,
                })
                .collect()
        }
        "object" => members_at(answers, &path, false)
            .iter()
            .map(|m| Draft {
                name: code(&format!("{}.{m}", field.name)),
                kind: "text",
                many: false,
                path: format!("{path}/{}", pointer_part(m)),
                item_path: None,
                key: false,
            })
            .collect(),
        k => vec![Draft {
            name,
            kind: scalar_kind(k),
            many: false,
            path,
            item_path: None,
            key: false,
        }],
    }
}

/// The manifest's output fields for these answers. JSON answers are read by the card's fields
/// (or, without any, by the members the answers share); a text or label answer is one field,
/// the whole answer; a tool step adds the tool's name. Fields no answer holds are left out.
pub fn output_fields(
    output_kind: &str,
    card_fields: &[CardOutputField],
    answers: &[&Value],
) -> Vec<OutputField> {
    let is_call = |a: &&&Value| a.get("tool_calls").is_some();
    let plain: Vec<&Value> = answers.iter().filter(|a| !is_call(a)).copied().collect();
    let calls: Vec<&Value> = answers.iter().filter(is_call).copied().collect();
    let objects = plain.iter().filter(|a| a.is_object()).count();

    let mut drafts: Vec<Draft> = Vec::new();
    if output_kind == "json" || (objects > 0 && objects * 2 >= plain.len()) {
        let fields: Vec<CardOutputField> = if card_fields.is_empty() {
            members_at(&plain, "", false)
                .into_iter()
                .map(|name| CardOutputField {
                    name,
                    kind: "text".into(),
                    ..Default::default()
                })
                .collect()
        } else {
            card_fields.to_vec()
        };
        for f in &fields {
            drafts.extend(drafts_for(f, &plain));
        }
    } else if !plain.is_empty() {
        drafts.push(Draft {
            name: if output_kind == "label" {
                "label"
            } else {
                "text"
            }
            .into(),
            kind: if output_kind == "label" {
                "choice"
            } else {
                "text"
            },
            many: false,
            path: String::new(),
            item_path: None,
            key: false,
        });
    }
    let mut out: Vec<OutputField> = drafts
        .into_iter()
        .filter_map(|d| finish(d, answers))
        .collect();
    if !calls.is_empty() && !out.iter().any(|f| f.path == "/tool_calls/0/name") {
        if let Some(f) = finish(
            Draft {
                name: "tool".into(),
                kind: "choice",
                many: false,
                path: "/tool_calls/0/name".into(),
                item_path: None,
                key: false,
            },
            answers,
        ) {
            out.push(f);
        }
    }
    // Each name once.
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for f in &mut out {
        let n = seen.entry(f.name.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            f.name = code(&format!("{}-{n}", f.name));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_calls_from_every_shape_become_one() {
        let openai = json!([{"id": "c1", "type": "function",
            "function": {"name": "lookup", "arguments": "{\"name\":\"A\"}"}}]);
        let anthropic = json!([{"type": "text", "text": "Looking."},
            {"type": "tool_use", "id": "c1", "name": "lookup", "input": {"name": "A"}}]);
        let gemini = json!([{"functionCall": {"name": "lookup", "args": {"name": "A"}}}]);
        let want = json!({"tool_calls": [{"id": "c1", "name": "lookup",
            "arguments": {"name": "A"}}]});
        assert_eq!(answer(openai, "json"), want);
        assert_eq!(answer(anthropic, "text"), want);
        let g = answer(gemini, "json");
        assert_eq!(g["tool_calls"][0]["id"], Value::Null);
        assert_eq!(g["tool_calls"][0]["arguments"]["name"], "A");
    }

    #[test]
    fn json_text_is_parsed_for_a_json_process_only() {
        let text = json!("{\"vendor\":\"A\",\"total\":12}");
        assert_eq!(answer(text.clone(), "json")["vendor"], "A");
        assert_eq!(answer(text.clone(), "text"), text);
        assert_eq!(answer(json!("true"), "label"), json!("true"));
        assert_eq!(answer(json!("not json"), "json"), json!("not json"));
    }

    #[test]
    fn anthropic_tool_results_become_tool_messages() {
        let stored = json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "c1", "content": [{"type": "text", "text": "{\"known\":true}"}]},
            {"type": "text", "text": "And now?"}]});
        let m = case_messages("user", stored["content"].clone(), &stored);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0]["content"], "And now?");
        assert_eq!(m[1]["role"], "tool");
        assert_eq!(m[1]["origin"], "tool_result");
        assert_eq!(m[1]["tool_call_id"], "c1");

        let openai = json!({"role": "assistant", "content": null, "tool_calls": [{"id": "c2",
            "type": "function", "function": {"name": "lookup", "arguments": "{}"}}]});
        let m = case_messages("assistant", Value::Null, &openai);
        assert_eq!(m[0]["tool_calls"][0]["name"], "lookup");
        assert_eq!(m[0]["tool_call_id"], Value::Null);
    }

    #[test]
    fn output_fields_follow_the_card_and_the_answers() {
        let a = json!({"invoice_number": "2026-118", "vendor": "A", "total": 12.5,
            "paid": true, "lines": [{"position": 1, "amount": 3.0}], "meta": {"x": {}}});
        let b = json!({"invoice_number": "2026-119", "vendor": null, "total": 7,
            "paid": false, "lines": []});
        let card = [
            ("invoice_number", "text"),
            ("vendor", "text"),
            ("total", "number"),
            ("paid", "boolean"),
            ("lines", "list"),
            ("missing", "text"),
            ("meta", "object"),
        ]
        .map(|(n, k)| CardOutputField {
            name: n.into(),
            kind: k.into(),
            ..Default::default()
        });
        let f = output_fields("json", &card, &[&a, &b]);
        let names: Vec<&str> = f.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "invoice_number",
                "vendor",
                "total",
                "paid",
                "lines.amount",
                "lines.position"
            ]
        );
        assert_eq!(f[1].nullable, Some(true));
        assert_eq!(f[2].json_type.as_deref(), Some("number"));
        assert_eq!(f[3].kind, "choice");
        assert_eq!(f[3].choices, Some(vec!["false".into(), "true".into()]));
        assert_eq!(f[5].item_path.as_deref(), Some("/position"));
        assert!(f[4].many);

        let labels = [json!("billing"), json!("refund"), json!("billing")];
        let refs: Vec<&Value> = labels.iter().collect();
        let f = output_fields("label", &[], &refs);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].path, "");
        assert_eq!(f[0].choices.as_ref().map(Vec::len), Some(2));
    }

    #[test]
    fn a_card_field_can_name_its_path_its_item_and_a_key() {
        let a = json!({"requirements": [{"category": "size", "quote": "Size M"},
            {"category": "colour", "quote": "Navy blue"}]});
        let call = json!({"tool_calls": [{"id": "c1", "name": "lookup_order",
            "arguments": {"order_id": "A-1", "quantity": 2}}]});
        let done = json!({"order_id": "A-1", "outcome": "changed"});
        let f = |n: &str, k: &str, p: Option<&str>, i: Option<&str>, key: bool| CardOutputField {
            name: n.into(),
            kind: k.into(),
            path: p.map(Into::into),
            item: i.map(Into::into),
            key,
        };
        let card = [
            f(
                "category",
                "choice",
                Some("/requirements"),
                Some("category"),
                false,
            ),
            f(
                "requirement",
                "quote",
                Some("requirements"),
                Some("/quote"),
                true,
            ),
        ];
        let out = output_fields("json", &card, &[&a]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].kind, "choice");
        assert!(out[0].many && !out[0].key);
        assert_eq!(
            (
                out[1].kind.as_str(),
                out[1].path.as_str(),
                out[1].item_path.as_deref()
            ),
            ("quote", "/requirements", Some("/quote"))
        );
        assert!(out[1].key);

        let card = [
            f("tool", "choice", Some("/tool_calls/0/name"), None, false),
            f(
                "tool_quantity",
                "number",
                Some("/tool_calls/0/arguments/quantity"),
                None,
                false,
            ),
            f("order_id", "text", None, None, false),
            f("outcome", "choice", None, None, false),
        ];
        let out = output_fields("json", &card, &[&call, &done]);
        let names: Vec<&str> = out.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["tool", "tool_quantity", "order_id", "outcome"]);
        assert_eq!(out[1].json_type.as_deref(), Some("integer"));
        assert!(out.iter().all(|f| f.nullable == Some(true) && !f.key));
    }
}
