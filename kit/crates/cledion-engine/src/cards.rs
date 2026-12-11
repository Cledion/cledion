//! Process cards: a model drafts what one AI process does from a stratified sample of its
//! traces; a person edits and confirms it. Only redacted trace text is sent, and only to the
//! model the caller passes in.

use cledion_db::{CardDraftRow, CardPatch, ProcessCard, TraceSample};
use cledion_llm::{JsonRequest, Provider};
use cledion_redact::PrivacyLevel;
use cledion_structure::{CardEstimate, CARD_SAMPLE};

use crate::{Engine, EngineError, Result, StoredContent};

/// The samples are scrubbed at this level before a prompt leaves, whatever the store's level:
/// standard keeps email addresses and phone numbers on this machine only, and a provider is
/// another machine.
const PROMPT_LEVEL: PrivacyLevel = PrivacyLevel::Strict;

/// `drafted_with` of a card written from the empty template, not by a model.
const TEMPLATE: &str = "template";

/// A card draft before it is sent: the request exactly as it leaves, what it is expected to cost,
/// what the one more request sent when the answer cannot be read adds to the request's user text,
/// and the sample it was made from.
pub struct CardPlan {
    pub request: JsonRequest,
    pub estimate: CardEstimate,
    pub repair: &'static str,
    samples: Vec<TraceSample>,
}

impl Engine {
    fn sample_or_refuse(&self, process_key: &str) -> Result<Vec<TraceSample>> {
        let samples = self.card_sample(process_key)?;
        if samples.is_empty() {
            return Err(EngineError::refused(
                "NO_TRACES",
                "this process has no traces to read",
            ));
        }
        Ok(samples)
    }

    pub fn card(&self, process_key: &str) -> Result<Option<ProcessCard>> {
        Ok(self.db.process_card(process_key)?)
    }

    /// The traces a draft reads: a few of each model, prompt version and outcome, over time.
    /// With no content stored, their prompts and answers are left out, whatever a row holds.
    pub fn card_sample(&self, process_key: &str) -> Result<Vec<TraceSample>> {
        let mut samples = self.db.process_sample(process_key, CARD_SAMPLE)?;
        if self.content == StoredContent::None {
            for s in &mut samples {
                s.system_text = None;
                s.input_json = None;
                s.output_json = None;
            }
        }
        Ok(samples)
    }

    /// What drafting the card on `model` is expected to cost.
    pub fn estimate_card(&self, process_key: &str, model: &str) -> Result<CardEstimate> {
        let samples = self.sample_or_refuse(process_key)?;
        Ok(cledion_structure::estimate_card(
            model,
            &cledion_traces::process_label(process_key),
            &samples,
            PROMPT_LEVEL,
        ))
    }

    /// What a draft of the card on `model` sends, exactly, and is expected to cost: for a
    /// preview the person approves before anything is sent.
    pub fn card_plan(&self, process_key: &str, model: &str) -> Result<CardPlan> {
        let samples = self.sample_or_refuse(process_key)?;
        let label = cledion_traces::process_label(process_key);
        Ok(CardPlan {
            request: cledion_structure::card_request(&label, &samples, PROMPT_LEVEL),
            estimate: cledion_structure::estimate_card(model, &label, &samples, PROMPT_LEVEL),
            repair: cledion_structure::REPAIR,
            samples,
        })
    }

    /// Drafts the card with `provider` and stores it as a draft. A card drafted again keeps its
    /// data rights, which only a person sets.
    pub async fn draft_card(
        &self,
        process_key: &str,
        provider: &dyn Provider,
    ) -> Result<ProcessCard> {
        let plan = self.card_plan(process_key, provider.model())?;
        self.draft_card_planned(process_key, plan, provider).await
    }

    /// Drafts the card by sending `plan`'s request, as [`Engine::card_plan`] made it, and stores
    /// it as a draft.
    pub async fn draft_card_planned(
        &self,
        process_key: &str,
        plan: CardPlan,
        provider: &dyn Provider,
    ) -> Result<ProcessCard> {
        let samples = plan.samples;
        tracing::info!(target: "cledion::cards", samples = samples.len(), "card draft started");
        let draft =
            cledion_structure::draft_card_from(provider, plan.request, &samples, PROMPT_LEVEL)
                .await
                .map_err(|e| {
                    tracing::warn!(target: "cledion::cards", code = e.code(), "card draft failed");
                    EngineError::refused(e.code(), "the model could not draft the card")
                })?;
        Ok(self.db.save_card_draft(process_key, &draft)?)
    }

    /// Stores an empty card for a person to fill in, with no model: the template a card is
    /// written from by hand. It names the traces a draft would read, so the person reads the same
    /// sample. A card the process has already is never replaced (`CARD_EXISTS`).
    pub fn new_card(&self, process_key: &str) -> Result<ProcessCard> {
        let exists = || {
            EngineError::refused(
                "CARD_EXISTS",
                "this process has a card already; edit it instead",
            )
        };
        if self.db.process_card(process_key)?.is_some() {
            return Err(exists());
        }
        let samples = self.sample_or_refuse(process_key)?;
        let card = self
            .db
            .insert_card_draft(
                process_key,
                &CardDraftRow {
                    task: String::new(),
                    input_kind: "text".into(),
                    output_kind: "text".into(),
                    input_fields: Vec::new(),
                    output_fields: Vec::new(),
                    rules: Vec::new(),
                    error_cost: None,
                    error_cost_note: String::new(),
                    labelers: String::new(),
                    open_questions: Vec::new(),
                    sample_trace_ids: samples.into_iter().map(|s| s.id).collect(),
                    drafted_with: TEMPLATE.into(),
                    prompt_sha: String::new(),
                    tokens_in: 0,
                    tokens_out: 0,
                    cost_usd: None,
                },
            )?
            .ok_or_else(exists)?;
        tracing::info!(target: "cledion::cards", "card template stored");
        Ok(card)
    }

    pub fn save_card(&self, process_key: &str, patch: &CardPatch) -> Result<ProcessCard> {
        Ok(self.db.update_card(process_key, patch)?)
    }

    /// Confirms a card, or refuses with `CARD_INCOMPLETE` and the missing parts as the message
    /// (comma-separated: task, output_fields, error_cost, labelers, data_rights).
    pub fn confirm_card(&self, process_key: &str) -> Result<ProcessCard> {
        match self.db.confirm_card(process_key)? {
            Ok(card) => {
                tracing::info!(target: "cledion::cards", "card confirmed");
                Ok(card)
            }
            Err(missing) => Err(EngineError::refused("CARD_INCOMPLETE", missing.join(","))),
        }
    }
}

#[cfg(test)]
mod tests {
    use cledion_db::NewTraceSource;
    use cledion_llm::{ProviderKind, StubProvider};
    use cledion_traces::TraceRow;
    use serde_json::json;

    use super::*;

    const KEY: &str = "prompt:invoice-extract";

    /// An engine whose store holds one trace of the invoice process, read at the standard level.
    fn engine_with_one_trace(dir: &std::path::Path) -> Engine {
        let engine = Engine::open(
            &dir.join("store.db"),
            &"34".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        engine.ensure_workspace("Card audit").unwrap();
        let workspace = engine.db().settings().unwrap().active_workspace_id;
        let source = engine
            .db()
            .insert_trace_source(&NewTraceSource {
                workspace_id: workspace.as_deref(),
                kind: "otel",
                name: "export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let input = json!({"messages": [{"role": "user",
            "content": "Invoice 118: mail jane@example.com or call +49 151 23456789"}]});
        engine
            .db()
            .insert_traces(
                &source,
                &[TraceRow {
                    external_trace_id: "t1".into(),
                    external_span_id: "s1".into(),
                    process_key: Some(KEY.into()),
                    prompt_name: Some("invoice-extract".into()),
                    prompt_version: Some("3".into()),
                    span_name: None,
                    provider: Some("anthropic".into()),
                    model: Some("claude-sonnet-5-5".into()),
                    system_text: Some("Extract the invoice fields as JSON.".into()),
                    input_json: Some(input.to_string()),
                    tools_json: None,
                    output_json: Some(json!({"total": 118}).to_string()),
                    tokens_in: Some(800),
                    cache_read_tokens: None,
                    cache_write_tokens: None,
                    tokens_out: Some(60),
                    cost_usd: Some(0.003),
                    latency_ms: Some(900),
                    is_error: false,
                    split_group: None,
                    user_group: None,
                    session_group: None,
                    redaction_count: 0,
                    started_at: "2026-11-20T09:00:00Z".into(),
                }],
                StoredContent::Redacted,
                &cledion_db::Writer {
                    read_id: None,
                    fingerprint: &|t: &str| engine.fingerprint(t),
                },
            )
            .unwrap();
        engine
    }

    #[tokio::test]
    async fn a_standard_store_sends_no_email_or_phone_number_to_the_model() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_one_trace(dir.path());
        assert_eq!(engine.privacy().unwrap(), PrivacyLevel::Standard);
        let stored = engine.card_sample(KEY).unwrap();
        assert!(stored[0]
            .input_json
            .as_deref()
            .unwrap()
            .contains("jane@example.com"));

        let stub = StubProvider::with_identity(ProviderKind::Anthropic, "claude-sonnet-5-5")
            .with_response(
                "process_card",
                json!({
                    "task": "Extract the invoice fields", "input_kind": "text",
                    "output_kind": "json", "input_fields": [], "output_fields": [],
                    "rules": [], "error_cost": "high", "error_cost_note": "",
                    "labelers": "accounts payable", "open_questions": []
                }),
            );
        engine.draft_card(KEY, &stub).await.unwrap();
        let prompt = &stub.requests()[0].user;
        assert!(
            prompt.contains("[EMAIL]") && prompt.contains("[PHONE]"),
            "{prompt}"
        );
        assert!(!prompt.contains("jane@example.com") && !prompt.contains("23456789"));
    }

    #[tokio::test]
    async fn with_no_content_stored_a_draft_sends_only_what_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        // The row was stored with its content; the engine now stores none, and sends none.
        drop(engine_with_one_trace(dir.path()));
        let engine = Engine::open(
            &dir.path().join("store.db"),
            &"34".repeat(32),
            crate::http_client().unwrap(),
            StoredContent::None,
        )
        .unwrap();
        let stub = StubProvider::with_identity(ProviderKind::Anthropic, "claude-sonnet-5-5")
            .with_response(
                "process_card",
                json!({
                    "task": "Extract the invoice fields", "input_kind": "text",
                    "output_kind": "json", "input_fields": [], "output_fields": [],
                    "rules": [], "error_cost": "high", "error_cost_note": "",
                    "labelers": "accounts payable", "open_questions": []
                }),
            );
        engine.draft_card(KEY, &stub).await.unwrap();
        let requests = stub.requests();
        assert_eq!(requests.len(), 1);
        let prompt = &requests[0].user;
        assert!(
            prompt.contains("model claude-sonnet-5-5 · prompt version 3 · ok"),
            "{prompt}"
        );
        for content in [
            "Invoice 118",
            "[EMAIL]",
            "Extract the invoice fields as JSON",
            "118}",
        ] {
            assert!(!prompt.contains(content), "{content} sent: {prompt}");
        }
        let instructions: Vec<&str> = prompt
            .lines()
            .filter(|l| l.starts_with("Instructions:"))
            .collect();
        assert_eq!(instructions, ["Instructions: none logged."], "{prompt}");
        assert_eq!(prompt.matches("(none logged)").count(), 2, "{prompt}");
    }

    #[test]
    fn a_new_card_is_empty_names_its_sample_and_never_replaces_a_card() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_one_trace(dir.path());
        assert_eq!(
            engine.new_card("prompt:other").unwrap_err().code(),
            "NO_TRACES"
        );
        let card = engine.new_card(KEY).unwrap();
        assert_eq!(card.status, "draft");
        assert_eq!(
            (
                card.task.as_str(),
                card.labelers.as_str(),
                card.error_cost.as_deref()
            ),
            ("", "", None)
        );
        assert!(card.output_fields.is_empty() && card.rules.is_empty());
        assert_eq!(card.drafted_with.as_deref(), Some("template"));
        assert_eq!(
            card.sample_trace_ids.len(),
            1,
            "the person reads the same sample"
        );
        assert_eq!((card.tokens_in, card.cost_usd), (Some(0), None));
        assert_eq!(
            engine.confirm_card(KEY).unwrap_err().code(),
            "CARD_INCOMPLETE",
            "an empty card is not confirmed"
        );

        assert_eq!(engine.new_card(KEY).unwrap_err().code(), "CARD_EXISTS");
        assert_eq!(
            engine.card(KEY).unwrap().unwrap(),
            card,
            "the card is untouched"
        );
    }

    #[test]
    fn engines_racing_for_a_new_card_store_one_and_refuse_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        drop(engine_with_one_trace(dir.path()));
        let engines: Vec<Engine> = (0..8)
            .map(|_| {
                Engine::open(
                    &dir.path().join("store.db"),
                    &"34".repeat(32),
                    crate::http_client().unwrap(),
                    crate::StoredContent::Redacted,
                )
                .unwrap()
            })
            .collect();
        let start = std::sync::Barrier::new(engines.len());
        let outcomes: Vec<std::result::Result<String, String>> = std::thread::scope(|s| {
            let racers: Vec<_> = engines
                .iter()
                .map(|e| {
                    let start = &start;
                    s.spawn(move || {
                        start.wait();
                        e.new_card(KEY)
                            .map(|c| c.id)
                            .map_err(|e| e.code().to_string())
                    })
                })
                .collect();
            racers.into_iter().map(|r| r.join().unwrap()).collect()
        });
        let won: Vec<&String> = outcomes.iter().filter_map(|o| o.as_ref().ok()).collect();
        assert_eq!(won.len(), 1, "{outcomes:?}");
        assert!(
            outcomes
                .iter()
                .filter_map(|o| o.as_ref().err())
                .all(|code| code == "CARD_EXISTS"),
            "{outcomes:?}"
        );
        assert_eq!(&engines[0].card(KEY).unwrap().unwrap().id, won[0]);
    }

    #[test]
    fn the_insert_only_write_refuses_when_a_card_landed_after_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_one_trace(dir.path());
        let other = Engine::open(
            &dir.path().join("store.db"),
            &"34".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        let first = other.new_card(KEY).unwrap();
        let template = engine.db().process_card(KEY).unwrap().unwrap();
        let row = cledion_db::CardDraftRow {
            task: "a later write".into(),
            input_kind: "text".into(),
            output_kind: "text".into(),
            input_fields: Vec::new(),
            output_fields: Vec::new(),
            rules: Vec::new(),
            error_cost: None,
            error_cost_note: String::new(),
            labelers: String::new(),
            open_questions: Vec::new(),
            sample_trace_ids: Vec::new(),
            drafted_with: TEMPLATE.into(),
            prompt_sha: String::new(),
            tokens_in: 0,
            tokens_out: 0,
            cost_usd: None,
        };
        assert!(engine.db().insert_card_draft(KEY, &row).unwrap().is_none());
        assert_eq!(engine.card(KEY).unwrap().unwrap(), template);
        assert_eq!(template.id, first.id);
    }
}
