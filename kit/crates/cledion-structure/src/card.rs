//! Process card drafting: one structured-JSON call over a stratified sample of a
//! process's traces. The sample was redacted at intake and is redacted once more before it
//! leaves; what comes back is cleaned, rules keep only evidence from the sample, and the data
//! rights are never drafted.

use cledion_db::{CardDraftRow, CardField, CardRule, TraceSample};
use cledion_llm::{JsonRequest, Provider, Usage};
use cledion_redact::PrivacyLevel;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{call_request, clean, clean_block, prompts, short, StructureError, TEMPERATURE};

/// Bumped whenever the card prompt or schema changes; its hash is stored with every draft.
pub const CARD_PROMPT_VERSION: &str = "card-2026-11-30.1";
/// How many traces a draft reads.
pub const CARD_SAMPLE: usize = 12;

const CARD_MAX_TOKENS: u32 = 4096;
/// Each part of a call (instructions, input, output) is cut to this many characters.
const PART_CHARS: usize = 2_000;
/// The instructions are the same for most calls of a process; they are shown in full once.
const SYSTEM_CHARS: usize = 4_000;
const MAX_RULES: usize = 8;
const MAX_QUESTIONS: usize = 5;
const MAX_FIELDS: usize = 30;

/// What drafting a card is expected to cost, before it runs.
#[derive(Debug, Clone, Serialize)]
pub struct CardEstimate {
    pub samples: usize,
    pub input_tokens: u32,
    pub output_tokens: u32,
    /// `None` for local models and models without a list price.
    pub cost_usd: Option<f64>,
}

/// A checked draft, ready for [`cledion_db::Db::save_card_draft`].
pub type CardDraft = CardDraftRow;

#[derive(Debug, Deserialize)]
struct FieldOut {
    name: String,
    kind: String,
    required: bool,
    description: String,
}

#[derive(Debug, Deserialize)]
struct RuleOut {
    text: String,
    evidence: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CardOut {
    task: String,
    input_kind: String,
    output_kind: String,
    input_fields: Vec<FieldOut>,
    output_fields: Vec<FieldOut>,
    rules: Vec<RuleOut>,
    error_cost: String,
    error_cost_note: String,
    labelers: String,
    open_questions: Vec<String>,
}

/// sha256 (hex) of the card prompt version and file.
pub fn card_prompt_sha() -> String {
    let mut h = Sha256::new();
    h.update(CARD_PROMPT_VERSION.as_bytes());
    h.update(b"\0");
    h.update(prompts::PROCESS_CARD.as_bytes());
    hex::encode(h.finalize())
}

/// The user message: the process and its numbered sample, each part redacted again and cut,
/// and the whole redacted once more as it leaves.
fn user_message(process: &str, samples: &[TraceSample], level: PrivacyLevel) -> String {
    let mut text = String::new();
    let mut last_system: Option<&str> = None;
    for (i, s) in samples.iter().enumerate() {
        text.push_str(&format!(
            "[s{}] model {} · prompt version {} · {}\n",
            i + 1,
            s.model.as_deref().unwrap_or("unknown"),
            s.prompt_version.as_deref().unwrap_or("none"),
            s.status,
        ));
        match s.system_text.as_deref().filter(|t| !t.trim().is_empty()) {
            Some(sys) if last_system == Some(sys) => {
                text.push_str("Instructions: same as the call before.\n");
            }
            Some(sys) => {
                text.push_str("Instructions:\n");
                text.push_str(&cut(&clean_block(sys, level), SYSTEM_CHARS));
                text.push('\n');
                last_system = Some(sys);
            }
            None => {
                text.push_str("Instructions: none logged.\n");
                last_system = None;
            }
        }
        for (label, part) in [("Input", &s.input_json), ("Output", &s.output_json)] {
            text.push_str(label);
            text.push_str(":\n");
            match part.as_deref().filter(|t| !t.trim().is_empty()) {
                Some(p) => text.push_str(&cut(&clean_block(p, level), PART_CHARS)),
                None => text.push_str("(none logged)"),
            }
            text.push('\n');
        }
        text.push('\n');
    }
    let (_, template) = prompts::parts(prompts::PROCESS_CARD);
    let message = prompts::render(
        template,
        &[
            ("process", &clean(process, level)),
            ("count", &samples.len().to_string()),
            ("samples", text.trim_end()),
        ],
    );
    cledion_redact::redact_text(&message, level).text
}

/// Cut to `max` characters, marking the cut.
fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push_str(" […cut]");
    out
}

/// Expected tokens and cost of drafting from `samples` on `model`.
pub fn estimate_card(
    model: &str,
    process: &str,
    samples: &[TraceSample],
    level: PrivacyLevel,
) -> CardEstimate {
    let (system, _) = prompts::parts(prompts::PROCESS_CARD);
    let input_tokens = cledion_llm::approx_tokens(system)
        + cledion_llm::approx_tokens(&user_message(process, samples, level));
    let output_tokens = 1_200;
    CardEstimate {
        samples: samples.len(),
        input_tokens,
        output_tokens,
        cost_usd: cledion_llm::estimate_cost_usd(
            model,
            Usage {
                input_tokens,
                output_tokens,
            },
        ),
    }
}

/// The request a draft of `process` sends, exactly as it leaves: the card prompt and the numbered
/// sample, redacted again at `level`. When the answer does not match the schema, the same request
/// is sent once more with one sentence added that says so.
pub fn card_request(process: &str, samples: &[TraceSample], level: PrivacyLevel) -> JsonRequest {
    let (system, _) = prompts::parts(prompts::PROCESS_CARD);
    JsonRequest {
        schema_name: "process_card".to_string(),
        system: system.to_string(),
        user: user_message(process, samples, level),
        schema: prompts::process_card_schema(),
        max_tokens: CARD_MAX_TOKENS,
        temperature: TEMPERATURE,
        // Set for ollama, as the plan states it, before the person's yes.
        context: None,
    }
}

/// Drafts the card of `process` from `samples` with `provider`.
pub async fn draft_card(
    provider: &dyn Provider,
    process: &str,
    samples: &[TraceSample],
    level: PrivacyLevel,
) -> Result<CardDraft, StructureError> {
    draft_card_from(
        provider,
        card_request(process, samples, level),
        samples,
        level,
    )
    .await
}

/// Drafts the card with `provider` by sending `request`, which [`card_request`] made from
/// `samples` at `level`.
pub async fn draft_card_from(
    provider: &dyn Provider,
    request: JsonRequest,
    samples: &[TraceSample],
    level: PrivacyLevel,
) -> Result<CardDraft, StructureError> {
    if samples.is_empty() {
        return Err(StructureError::Empty);
    }
    let mut usage = Usage::default();
    let out: CardOut = call_request(provider, request, &mut usage).await?;
    let model = provider.model().to_string();
    tracing::info!(
        target: "cledion::structure",
        samples = samples.len(),
        rules = out.rules.len(),
        input_tokens = usage.input_tokens,
        output_tokens = usage.output_tokens,
        "card drafted"
    );
    Ok(CardDraftRow {
        task: short(&clean(&out.task, level), 240),
        input_kind: clean(&out.input_kind, level),
        output_kind: clean(&out.output_kind, level),
        input_fields: fields(out.input_fields, level),
        output_fields: fields(out.output_fields, level),
        rules: rules(out.rules, samples, level),
        error_cost: Some(clean(&out.error_cost, level)),
        error_cost_note: short(&clean(&out.error_cost_note, level), 240),
        labelers: short(&clean(&out.labelers, level), 120),
        open_questions: open_questions(out.open_questions, level),
        sample_trace_ids: samples.iter().map(|s| s.id.clone()).collect(),
        drafted_with: format!("{}:{model}", provider.kind().as_str()),
        prompt_sha: card_prompt_sha(),
        tokens_in: i64::from(usage.input_tokens),
        tokens_out: i64::from(usage.output_tokens),
        cost_usd: cledion_llm::estimate_cost_usd(&model, usage),
    })
}

fn fields(items: Vec<FieldOut>, level: PrivacyLevel) -> Vec<CardField> {
    let mut out: Vec<CardField> = Vec::new();
    for f in items {
        let name = short(&clean(&f.name, level), 60);
        if name.is_empty() || out.iter().any(|o| o.name == name) {
            continue;
        }
        out.push(CardField {
            name,
            kind: clean(&f.kind, level),
            required: f.required,
            description: short(&clean(&f.description, level), 200),
            path: None,
            item: None,
            key: false,
        });
    }
    out.truncate(MAX_FIELDS);
    out
}

/// Rules with evidence mapped from `s1`… to trace ids; evidence outside the sample is dropped.
fn rules(items: Vec<RuleOut>, samples: &[TraceSample], level: PrivacyLevel) -> Vec<CardRule> {
    let mut out: Vec<CardRule> = Vec::new();
    for r in items {
        let text = short(&clean(&r.text, level), 240);
        if text.is_empty() || out.iter().any(|o| o.text == text) {
            continue;
        }
        let mut evidence: Vec<String> = Vec::new();
        for e in r.evidence {
            let n = e
                .trim()
                .trim_matches(['[', ']'])
                .trim_start_matches(['s', 'S'])
                .parse::<usize>()
                .ok();
            if let Some(s) = n
                .and_then(|n| n.checked_sub(1))
                .and_then(|i| samples.get(i))
            {
                if !evidence.contains(&s.id) {
                    evidence.push(s.id.clone());
                }
            }
        }
        out.push(CardRule { text, evidence });
    }
    out.truncate(MAX_RULES);
    out
}

fn open_questions(items: Vec<String>, level: PrivacyLevel) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for q in items {
        let q = short(&clean(&q, level), 200);
        if !q.is_empty() && !out.contains(&q) {
            out.push(q);
        }
    }
    out.truncate(MAX_QUESTIONS);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cledion_llm::{ProviderKind, StubProvider};
    use serde_json::json;

    fn sample(id: &str, input: &str, output: &str) -> TraceSample {
        TraceSample {
            id: id.into(),
            model: Some("claude-sonnet-5-5".into()),
            prompt_version: Some("3".into()),
            status: "ok".into(),
            started_at: "2026-11-20T10:00:00Z".into(),
            system_text: Some("Extract the invoice fields as JSON.".into()),
            input_json: Some(input.into()),
            output_json: Some(output.into()),
        }
    }

    #[test]
    fn prompt_has_both_parts_and_placeholders() {
        let (system, user) = prompts::parts(prompts::PROCESS_CARD);
        assert!(system.contains("[IBAN]"));
        assert!(system.contains("never the people"));
        assert!(user.contains("{{samples}}"));
    }

    #[test]
    fn message_redacts_again_numbers_and_folds_repeated_instructions() {
        let samples = [
            sample("t1", r#"{"text":"pay to DE89370400440532013000"}"#, "{}"),
            sample("t2", r#"{"text":"mail anna@example.com"}"#, "{}"),
        ];
        let msg = user_message("invoice-extract", &samples, PrivacyLevel::Standard);
        assert!(msg.contains("[s1]") && msg.contains("[s2]"));
        assert!(
            !msg.contains("DE89370400440532013000"),
            "IBAN redacted again"
        );
        assert!(
            msg.contains("anna@example.com"),
            "emails stay at the standard level"
        );
        let strict = user_message("invoice-extract", &samples, PrivacyLevel::Strict);
        assert!(
            !strict.contains("anna@example.com"),
            "and go at the strict level"
        );
        assert_eq!(msg.matches("Extract the invoice fields").count(), 1);
        assert!(msg.contains("same as the call before"));
    }

    #[test]
    fn a_call_without_instructions_breaks_the_fold() {
        let mut bare = sample("t2", "{}", "{}");
        bare.system_text = None;
        let samples = [sample("t1", "{}", "{}"), bare, sample("t3", "{}", "{}")];
        let msg = user_message("invoice-extract", &samples, PrivacyLevel::Standard);
        assert_eq!(msg.matches("Extract the invoice fields").count(), 2);
        assert!(!msg.contains("same as the call before"));
    }

    #[tokio::test]
    async fn draft_maps_evidence_and_cleans_the_answer() {
        let stub = StubProvider::with_identity(ProviderKind::Anthropic, "claude-sonnet-5-5")
            .with_response(
                "process_card",
                json!({
                    "task": "Extract the supplier and amount from an invoice as JSON",
                    "input_kind": "text",
                    "output_kind": "json",
                    "input_fields": [{"name": "text", "kind": "text", "required": true, "description": "the invoice text"}],
                    "output_fields": [
                        {"name": "supplier", "kind": "text", "required": true, "description": "who sent it"},
                        {"name": "supplier", "kind": "text", "required": true, "description": "twice"},
                        {"name": "iban", "kind": "text", "required": false, "description": "e.g. DE89370400440532013000"}
                    ],
                    "rules": [
                        {"text": "Amounts use a dot", "evidence": ["s2", "[s1]", "s9", "s2"]},
                        {"text": "", "evidence": []}
                    ],
                    "error_cost": "high",
                    "error_cost_note": "A wrong IBAN pays the wrong account.",
                    "labelers": "accounts payable",
                    "open_questions": ["Which currency when none is given?", "Which currency when none is given?"]
                }),
            );
        let samples = [sample("t1", "a", "b"), sample("t2", "c", "d")];
        let d = draft_card(&stub, "invoice-extract", &samples, PrivacyLevel::Standard)
            .await
            .unwrap();
        assert_eq!(d.output_fields.len(), 2, "duplicate field dropped");
        assert!(!d.output_fields[1].description.contains("DE8937"));
        assert_eq!(d.rules.len(), 1);
        assert_eq!(
            d.rules[0].evidence,
            vec!["t2".to_string(), "t1".to_string()]
        );
        assert_eq!(d.error_cost.as_deref(), Some("high"));
        assert_eq!(d.open_questions.len(), 1);
        assert_eq!(d.sample_trace_ids, vec!["t1".to_string(), "t2".to_string()]);
        assert!(d.drafted_with.ends_with("claude-sonnet-5-5"));
        assert_eq!(d.prompt_sha, card_prompt_sha());
    }

    #[tokio::test]
    async fn no_sample_no_call() {
        let stub = StubProvider::new();
        let err = draft_card(&stub, "x", &[], PrivacyLevel::Standard)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "NOTHING_TO_STRUCTURE");
    }
}
