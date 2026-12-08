//! The prompt files and the JSON Schemas each stage asks for.
//!
//! A prompt file holds a system part after `<!-- system -->` and a user template after
//! `<!-- user -->`; `{{name}}` in the template is filled once, in a single pass, so text put in
//! (the timeline) is never read for placeholders itself.

use serde_json::{json, Value};

pub(crate) const SEGMENT: &str = include_str!("../prompts/segment.md");
pub(crate) const STEPS: &str = include_str!("../prompts/steps.md");
pub(crate) const PROCESS_MAP: &str = include_str!("../prompts/process_map.md");
pub(crate) const EXAMPLES: &str = include_str!("../prompts/examples.md");
pub(crate) const PROCESS_CARD: &str = include_str!("../prompts/process_card.md");

pub(crate) const ALL: [(&str, &str); 4] = [
    ("segment", SEGMENT),
    ("steps", STEPS),
    ("process_map", PROCESS_MAP),
    ("examples", EXAMPLES),
];

const SYSTEM_MARK: &str = "<!-- system -->";
const USER_MARK: &str = "<!-- user -->";

/// `(system, user template)` of a prompt file.
pub(crate) fn parts(raw: &'static str) -> (&'static str, &'static str) {
    let after_system = raw
        .split_once(SYSTEM_MARK)
        .map(|(_, rest)| rest)
        .unwrap_or(raw);
    match after_system.split_once(USER_MARK) {
        Some((system, user)) => (system.trim(), user.trim()),
        None => (after_system.trim(), ""),
    }
}

/// Fills `{{name}}` from `vars`; unknown names stay as written.
pub(crate) fn render(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len() + 1024);
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        match after.find("}}") {
            Some(close) => {
                let name = after[..close].trim();
                match vars.iter().find(|(k, _)| *k == name) {
                    Some((_, v)) => out.push_str(v),
                    None => {
                        out.push_str("{{");
                        out.push_str(&after[..close]);
                        out.push_str("}}");
                    }
                }
                rest = &after[close + 2..];
            }
            None => {
                out.push_str(&rest[open..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

fn ids() -> Value {
    json!({ "type": "array", "items": { "type": "string" } })
}

fn strings() -> Value {
    json!({ "type": "array", "items": { "type": "string" } })
}

pub(crate) fn segment_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["tasks"],
        "properties": {
            "tasks": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["title", "summary", "start_ms", "end_ms"],
                    "properties": {
                        "title": { "type": "string" },
                        "summary": { "type": "string" },
                        "start_ms": { "type": "integer" },
                        "end_ms": { "type": "integer" }
                    }
                }
            }
        }
    })
}

pub(crate) fn steps_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["steps"],
        "properties": {
            "steps": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": [
                        "title", "instruction", "app", "is_decision", "frame_ids",
                        "segment_ids", "document_ids", "inputs", "outputs", "open_questions"
                    ],
                    "properties": {
                        "title": { "type": "string" },
                        "instruction": { "type": "string" },
                        "app": { "type": ["string", "null"] },
                        "is_decision": { "type": "boolean" },
                        "frame_ids": ids(),
                        "segment_ids": ids(),
                        "document_ids": ids(),
                        "inputs": strings(),
                        "outputs": strings(),
                        "open_questions": strings()
                    }
                }
            }
        }
    })
}

pub(crate) fn process_map_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["nodes", "edges"],
        "properties": {
            "nodes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key", "kind", "step_index", "label"],
                    "properties": {
                        "key": { "type": "string" },
                        "kind": { "type": "string", "enum": ["start", "end", "step", "decision"] },
                        "step_index": { "type": ["integer", "null"] },
                        "label": { "type": "string" }
                    }
                }
            },
            "edges": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["from", "to", "condition"],
                    "properties": {
                        "from": { "type": "string" },
                        "to": { "type": "string" },
                        "condition": { "type": ["string", "null"] }
                    }
                }
            }
        }
    })
}

pub(crate) fn examples_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["examples"],
        "properties": {
            "examples": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["step_index", "input", "expected_output"],
                    "properties": {
                        "step_index": { "type": "integer" },
                        "input": { "type": "string" },
                        "expected_output": { "type": "string" }
                    }
                }
            }
        }
    })
}

fn card_fields() -> Value {
    json!({
        "type": "array",
        "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["name", "kind", "required", "description"],
            "properties": {
                "name": { "type": "string" },
                "kind": { "type": "string", "enum": ["text", "number", "date", "boolean", "choice", "list", "object"] },
                "required": { "type": "boolean" },
                "description": { "type": "string" }
            }
        }
    })
}

pub(crate) fn process_card_schema() -> Value {
    let kind = json!({ "type": "string", "enum": ["text", "json", "label", "other"] });
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "task", "input_kind", "output_kind", "input_fields", "output_fields", "rules",
            "error_cost", "error_cost_note", "labelers", "open_questions"
        ],
        "properties": {
            "task": { "type": "string" },
            "input_kind": kind,
            "output_kind": kind,
            "input_fields": card_fields(),
            "output_fields": card_fields(),
            "rules": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["text", "evidence"],
                    "properties": {
                        "text": { "type": "string" },
                        "evidence": strings()
                    }
                }
            },
            "error_cost": { "type": "string", "enum": ["low", "medium", "high"] },
            "error_cost_note": { "type": "string" },
            "labelers": { "type": "string" },
            "open_questions": strings()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_prompt_has_both_parts_and_its_placeholders() {
        for (name, raw) in ALL {
            let (system, user) = parts(raw);
            assert!(!system.is_empty() && !user.is_empty(), "{name}");
            assert!(!system.contains(USER_MARK), "{name}");
            assert!(system.contains("[IBAN]"), "{name} keeps placeholders");
            assert!(
                system.contains("never the person"),
                "{name} never judges people"
            );
        }
        assert!(parts(SEGMENT).1.contains("{{timeline}}"));
        assert!(parts(STEPS).1.contains("{{timeline}}"));
        assert!(parts(PROCESS_MAP).1.contains("{{steps}}"));
        assert!(parts(EXAMPLES).1.contains("{{steps}}"));
    }

    #[test]
    fn render_is_single_pass() {
        let out = render(
            "a {{x}} b {{ y }} c {{z}} {{open",
            &[("x", "{{y}}"), ("y", "Y")],
        );
        assert_eq!(out, "a {{y}} b Y c {{z}} {{open");
    }
}
