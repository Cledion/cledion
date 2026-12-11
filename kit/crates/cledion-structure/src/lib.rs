//! Structuring: a kept capture session becomes tasks, ordered steps with evidence, a
//! process map and grounded input → output examples.
//!
//! Five stages, each but the first one structured-JSON call per task to the provider the user
//! chose: assemble (no model), segment, steps, process map, examples. The job's payload holds
//! what every finished stage produced, so [`Structurer::resume`] continues after the last one.
//! Only text that was redacted on the device is sent, and it is redacted once more as a whole
//! before it leaves. Logs carry codes and counts, never content.

mod assemble;
mod card;
mod map;
mod prompts;

use std::collections::HashSet;
use std::sync::Arc;

use cledion_db::types::{
    Evidence, ExampleRow, JobRow, ProcessEdgeRow, ProcessNodeRow, SessionStatus, StepRow, TaskPatch,
};
use cledion_db::{new_id, now_iso, Db};
use cledion_llm::{JsonRequest, LlmError, Provider, Usage};
use cledion_redact::PrivacyLevel;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use assemble::Assembled;
pub use card::{
    card_request, draft_card, draft_card_from, estimate_card, CardDraft, CardEstimate,
    CARD_PROMPT_VERSION, CARD_SAMPLE,
};
use map::MapOut;

/// Bumped whenever a prompt or a schema changes; recorded with every structured task.
pub const PROMPT_VERSION: &str = "structure-2026-11-28.1";

/// The job kind in the `job` table.
pub const JOB_KIND: &str = "structure";

const TEMPERATURE: f32 = 0.2;
const SEGMENT_MAX_TOKENS: u32 = 1024;
const STEPS_MAX_TOKENS: u32 = 4096;
const MAP_MAX_TOKENS: u32 = 2048;
const EXAMPLES_MAX_TOKENS: u32 = 4096;
const MAX_TASKS: usize = 5;
const MAX_STEPS: usize = 30;
const MAX_EXAMPLES: usize = 12;
const TITLE_CHARS: usize = 60;
/// What the step listing sent to the map and examples stages is assumed to cost, for estimates.
const STEP_LISTING_TOKENS: u32 = 1024;

/// sha256 (hex) of the prompt version and every prompt file, in a fixed order.
pub fn prompt_sha() -> String {
    let mut h = Sha256::new();
    h.update(PROMPT_VERSION.as_bytes());
    for (name, text) in prompts::ALL {
        h.update(b"\0");
        h.update(name.as_bytes());
        h.update(b"\0");
        h.update(text.as_bytes());
    }
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Assemble,
    Segment,
    Steps,
    ProcessMap,
    Examples,
    Done,
}

impl Stage {
    /// Stages finished before this one starts.
    fn index(self) -> u8 {
        match self {
            Stage::Assemble => 0,
            Stage::Segment => 1,
            Stage::Steps => 2,
            Stage::ProcessMap => 3,
            Stage::Examples => 4,
            Stage::Done => 5,
        }
    }

    fn next(self) -> Stage {
        match self {
            Stage::Assemble => Stage::Segment,
            Stage::Segment => Stage::Steps,
            Stage::Steps => Stage::ProcessMap,
            Stage::ProcessMap => Stage::Examples,
            Stage::Examples | Stage::Done => Stage::Done,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Stage::Assemble => "assemble",
            Stage::Segment => "segment",
            Stage::Steps => "steps",
            Stage::ProcessMap => "process_map",
            Stage::Examples => "examples",
            Stage::Done => "done",
        }
    }
}

/// Sent when a stage starts (`done` = stages finished) and once more with `Stage::Done`.
#[derive(Debug, Clone, Serialize)]
pub struct Progress {
    pub job_id: String,
    pub session_id: String,
    pub stage: Stage,
    pub done: u8,
    pub total: u8,
    pub usage: Usage,
    pub cost_usd: Option<f64>,
}

/// What structuring a session is expected to cost, before it runs.
#[derive(Debug, Clone, Serialize)]
pub struct Estimate {
    pub input_tokens: u32,
    pub output_tokens_max: u32,
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StructureOutcome {
    pub job_id: String,
    pub task_ids: Vec<String>,
    pub usage: Usage,
    pub cost_usd: Option<f64>,
}

/// Codes only: no content in any variant.
#[derive(Debug, thiserror::Error)]
pub enum StructureError {
    #[error("no such session")]
    NoSuchSession,
    /// The session was not kept by the user.
    #[error("the session was not kept")]
    NotReviewed,
    /// Nothing in the session (or in the model's answer) to structure.
    #[error("nothing to structure")]
    Empty,
    #[error("model: {0}")]
    Llm(#[from] LlmError),
    #[error("db: {0}")]
    Db(#[from] cledion_db::DbError),
    #[error("invalid: {0}")]
    Invalid(&'static str),
}

impl StructureError {
    pub fn code(&self) -> &'static str {
        match self {
            StructureError::NoSuchSession => "NO_SUCH_SESSION",
            StructureError::NotReviewed => "SESSION_NOT_KEPT",
            StructureError::Empty => "NOTHING_TO_STRUCTURE",
            StructureError::Llm(e) => match e.code() {
                "not_configured" => "LLM_NOT_CONFIGURED",
                "host_not_allowed" => "LLM_HOST_NOT_ALLOWED",
                "auth" => "LLM_AUTH",
                "rate_limited" => "LLM_RATE_LIMITED",
                "http" => "LLM_HTTP",
                "transport" => "LLM_TRANSPORT",
                "timeout" => "LLM_TIMEOUT",
                "decode" => "LLM_DECODE",
                "schema_invalid" => "LLM_SCHEMA_INVALID",
                "refused" => "LLM_REFUSED",
                "context_too_small" => "LLM_CONTEXT_TOO_SMALL",
                "prompt_cut" => "LLM_PROMPT_CUT",
                _ => "LLM",
            },
            StructureError::Db(_) => "DB",
            StructureError::Invalid(_) => "INVALID",
        }
    }
}

// ---- job state (the job payload) --------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JobState {
    prompt_version: String,
    session_id: String,
    /// The stage to run next.
    next: Stage,
    #[serde(default)]
    tasks: Vec<TaskState>,
    #[serde(default)]
    usage: Usage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TaskState {
    task_id: String,
    title: String,
    summary: Option<String>,
    /// Milliseconds from the session's start; `None` for the whole recording.
    span: Option<(u64, u64)>,
    /// Created by this job (its summary is ours to set).
    created: bool,
    steps: Option<Vec<StepOut>>,
    map: Option<MapOut>,
    examples: Option<Vec<ExampleOut>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct StepOut {
    id: String,
    title: String,
    instruction: String,
    app: Option<String>,
    pub(crate) is_decision: bool,
    evidence: Evidence,
    inputs: Vec<String>,
    outputs: Vec<String>,
    #[serde(default)]
    open_questions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct ExampleOut {
    step_index: Option<usize>,
    input: String,
    expected_output: String,
}

// ---- model answers (read leniently, cleaned after) ---------------------------------------------

#[derive(Debug, Deserialize)]
struct SegmentAnswer {
    tasks: Vec<SegmentTask>,
}

#[derive(Debug, Deserialize)]
struct SegmentTask {
    title: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    start_ms: Option<f64>,
    #[serde(default)]
    end_ms: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct StepsAnswer {
    steps: Vec<StepAnswer>,
}

#[derive(Debug, Deserialize)]
struct StepAnswer {
    title: String,
    instruction: String,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    is_decision: bool,
    #[serde(default)]
    frame_ids: Vec<String>,
    #[serde(default)]
    segment_ids: Vec<String>,
    #[serde(default)]
    document_ids: Vec<String>,
    #[serde(default)]
    inputs: Vec<String>,
    #[serde(default)]
    outputs: Vec<String>,
    #[serde(default)]
    open_questions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ExamplesAnswer {
    examples: Vec<ExampleAnswer>,
}

#[derive(Debug, Deserialize)]
struct ExampleAnswer {
    #[serde(default)]
    step_index: Option<f64>,
    input: String,
    expected_output: String,
}

/// A task from the segment answer: title, summary, span.
type FoundTask = (String, Option<String>, Option<(u64, u64)>);

// ---- the structurer ---------------------------------------------------------------------------

pub struct Structurer {
    db: Arc<Db>,
    provider: Arc<dyn Provider>,
    privacy: PrivacyLevel,
}

impl std::fmt::Debug for Structurer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Structurer")
            .field("provider", &self.provider.kind())
            .field("model", &self.provider.model())
            .field("privacy", &self.privacy)
            .finish()
    }
}

struct Session {
    id: String,
    task_id: Option<String>,
    workspace_id: Option<String>,
    assembled: Assembled,
}

impl Structurer {
    pub fn new(db: Arc<Db>, provider: Arc<dyn Provider>, privacy: PrivacyLevel) -> Self {
        Structurer {
            db,
            provider,
            privacy,
        }
    }

    /// Tokens and cost of structuring the session as one task, from the assembled timeline.
    pub fn estimate(&self, session_id: &str) -> Result<Estimate, StructureError> {
        let session = self.load(session_id)?;
        let timeline = approx(&session.assembled.timeline(None));
        let prompt = |raw: &'static str| {
            let (system, user) = prompts::parts(raw);
            approx(system).saturating_add(approx(user))
        };
        let mut input = 0u32;
        let mut output = 0u32;
        if session.task_id.is_none() {
            input = input.saturating_add(prompt(prompts::SEGMENT) + timeline);
            output = output.saturating_add(SEGMENT_MAX_TOKENS);
        }
        input = input
            .saturating_add(prompt(prompts::STEPS) + timeline)
            .saturating_add(prompt(prompts::PROCESS_MAP) + STEP_LISTING_TOKENS)
            .saturating_add(prompt(prompts::EXAMPLES) + timeline + STEP_LISTING_TOKENS);
        output = output
            .saturating_add(STEPS_MAX_TOKENS)
            .saturating_add(MAP_MAX_TOKENS)
            .saturating_add(EXAMPLES_MAX_TOKENS);
        let usage = Usage {
            input_tokens: input,
            output_tokens: output,
        };
        Ok(Estimate {
            input_tokens: input,
            output_tokens_max: output,
            cost_usd: cledion_llm::estimate_cost_usd(self.provider.model(), usage),
        })
    }

    /// Structures a kept session in a new job.
    pub async fn structure_session(
        &self,
        session_id: &str,
        on_progress: impl Fn(Progress) + Send + Sync,
    ) -> Result<StructureOutcome, StructureError> {
        let session = self.load(session_id)?;
        let job_id = new_id();
        let state = JobState {
            prompt_version: PROMPT_VERSION.to_string(),
            session_id: session.id.clone(),
            next: Stage::Assemble,
            tasks: Vec::new(),
            usage: Usage::default(),
        };
        let now = now_iso();
        self.db.insert_job(JobRow {
            id: job_id.clone(),
            kind: JOB_KIND.to_string(),
            status: "queued".to_string(),
            target_id: Some(session.id.clone()),
            payload: to_payload(&state)?,
            attempts: 0,
            error_code: None,
            created_at: now.clone(),
            updated_at: now,
        })?;
        tracing::info!(code = "STRUCTURE_STARTED", "structure");
        self.run(&job_id, state, &session, &on_progress).await
    }

    /// Continues a structuring job after its last finished stage. A finished job returns its
    /// outcome without calling the model.
    pub async fn resume(
        &self,
        job_id: &str,
        on_progress: impl Fn(Progress) + Send + Sync,
    ) -> Result<StructureOutcome, StructureError> {
        let job = self
            .db
            .job(job_id)?
            .ok_or(StructureError::Invalid("no such job"))?;
        if job.kind != JOB_KIND {
            return Err(StructureError::Invalid("not a structure job"));
        }
        let state: JobState = serde_json::from_value(job.payload)
            .map_err(|_| StructureError::Invalid("job payload"))?;
        if state.next == Stage::Done && job.status == "done" {
            return Ok(self.outcome(job_id, &state));
        }
        let session = self.load(&state.session_id)?;
        tracing::info!(
            code = "STRUCTURE_RESUMED",
            stage = state.next.code(),
            "structure"
        );
        self.run(job_id, state, &session, &on_progress).await
    }

    // ---- internals ----------------------------------------------------------------------

    fn load(&self, session_id: &str) -> Result<Session, StructureError> {
        let records = self
            .db
            .session_records(session_id)?
            .ok_or(StructureError::NoSuchSession)?;
        if records.session.status != SessionStatus::Kept {
            return Err(StructureError::NotReviewed);
        }
        let assembled = assemble::assemble(&records, self.privacy);
        if assembled.lines.is_empty() {
            return Err(StructureError::Empty);
        }
        Ok(Session {
            id: records.session.id,
            task_id: records.session.task_id,
            workspace_id: records.session.workspace_id,
            assembled,
        })
    }

    fn outcome(&self, job_id: &str, state: &JobState) -> StructureOutcome {
        StructureOutcome {
            job_id: job_id.to_string(),
            task_ids: state.tasks.iter().map(|t| t.task_id.clone()).collect(),
            usage: state.usage,
            cost_usd: self.cost(state.usage),
        }
    }

    fn cost(&self, usage: Usage) -> Option<f64> {
        cledion_llm::estimate_cost_usd(self.provider.model(), usage)
    }

    fn save(&self, job_id: &str, state: &JobState) -> Result<(), StructureError> {
        self.db
            .update_job(job_id, "running", None, &to_payload(state)?)?;
        Ok(())
    }

    async fn run(
        &self,
        job_id: &str,
        mut state: JobState,
        session: &Session,
        on_progress: &(impl Fn(Progress) + Send + Sync),
    ) -> Result<StructureOutcome, StructureError> {
        self.save(job_id, &state)?;
        match self.stages(job_id, &mut state, session, on_progress).await {
            Ok(()) => {
                self.db
                    .update_job(job_id, "done", None, &to_payload(&state)?)?;
                tracing::info!(
                    code = "STRUCTURE_DONE",
                    tasks = state.tasks.len(),
                    input_tokens = state.usage.input_tokens,
                    output_tokens = state.usage.output_tokens,
                    "structure"
                );
                Ok(self.outcome(job_id, &state))
            }
            Err(e) => {
                let payload = to_payload(&state).unwrap_or_default();
                let _ = self
                    .db
                    .update_job(job_id, "failed", Some(e.code()), &payload);
                tracing::warn!(
                    code = "STRUCTURE_FAILED",
                    error = e.code(),
                    stage = state.next.code(),
                    "structure"
                );
                Err(e)
            }
        }
    }

    async fn stages(
        &self,
        job_id: &str,
        state: &mut JobState,
        session: &Session,
        on_progress: &(impl Fn(Progress) + Send + Sync),
    ) -> Result<(), StructureError> {
        loop {
            on_progress(Progress {
                job_id: job_id.to_string(),
                session_id: session.id.clone(),
                stage: state.next,
                done: state.next.index(),
                total: Stage::Done.index(),
                usage: state.usage,
                cost_usd: self.cost(state.usage),
            });
            match state.next {
                Stage::Done => return Ok(()),
                Stage::Assemble => {}
                Stage::Segment => self.segment(state, session).await?,
                Stage::Steps => {
                    for i in 0..state.tasks.len() {
                        if state.tasks[i].steps.is_none() {
                            let steps = self
                                .steps(&state.tasks[i], session, &mut state.usage)
                                .await?;
                            state.tasks[i].steps = Some(steps);
                            self.save(job_id, state)?;
                        }
                    }
                }
                Stage::ProcessMap => {
                    for i in 0..state.tasks.len() {
                        if state.tasks[i].map.is_none() {
                            let map = self.process_map(&state.tasks[i], &mut state.usage).await?;
                            let task = &mut state.tasks[i];
                            if let Some(steps) = task.steps.as_mut() {
                                map.sync_decisions(steps);
                            }
                            task.map = Some(map);
                            self.save(job_id, state)?;
                        }
                    }
                }
                Stage::Examples => {
                    for i in 0..state.tasks.len() {
                        if state.tasks[i].examples.is_none() {
                            let examples = self
                                .examples(&state.tasks[i], session, &mut state.usage)
                                .await?;
                            state.tasks[i].examples = Some(examples);
                            self.save(job_id, state)?;
                        }
                    }
                    self.finalize(state, session)?;
                }
            }
            tracing::info!(
                code = "STRUCTURE_STAGE_DONE",
                stage = state.next.code(),
                tasks = state.tasks.len(),
                "structure"
            );
            state.next = state.next.next();
            self.save(job_id, state)?;
        }
    }

    /// One structured-JSON call with one repair round (see [`call_json`]).
    async fn call<T: DeserializeOwned>(
        &self,
        schema_name: &str,
        raw_prompt: &'static str,
        user: String,
        schema: serde_json::Value,
        max_tokens: u32,
        usage: &mut Usage,
    ) -> Result<T, StructureError> {
        call_json(
            self.provider.as_ref(),
            schema_name,
            raw_prompt,
            user,
            schema,
            max_tokens,
            usage,
        )
        .await
    }

    async fn segment(&self, state: &mut JobState, session: &Session) -> Result<(), StructureError> {
        if !state.tasks.is_empty() {
            return Ok(());
        }
        if let Some(task_id) = &session.task_id {
            let detail = self
                .db
                .task_detail(task_id)?
                .ok_or(StructureError::Invalid("session task is missing"))?;
            state.tasks.push(TaskState {
                task_id: task_id.clone(),
                title: detail.task.title,
                summary: detail.summary,
                span: None,
                created: false,
                steps: None,
                map: None,
                examples: None,
            });
            return Ok(());
        }
        let a = &session.assembled;
        let (_, template) = prompts::parts(prompts::SEGMENT);
        let apps = a.apps.join(", ");
        let timeline = a.timeline(None);
        let user = prompts::render(
            template,
            &[
                ("session_title", a.title.as_str()),
                ("apps", apps.as_str()),
                ("timeline", timeline.as_str()),
            ],
        );
        let answer: SegmentAnswer = self
            .call(
                "segment",
                prompts::SEGMENT,
                user,
                prompts::segment_schema(),
                SEGMENT_MAX_TOKENS,
                &mut state.usage,
            )
            .await?;
        let mut found: Vec<FoundTask> = answer
            .tasks
            .into_iter()
            .filter_map(|t| {
                let title = short(&t.title, TITLE_CHARS);
                if title.is_empty() {
                    return None;
                }
                let summary = t
                    .summary
                    .map(|s| clean(&s, self.privacy))
                    .filter(|s| !s.is_empty());
                let start = to_ms(t.start_ms).unwrap_or(0);
                let end = to_ms(t.end_ms).unwrap_or(u64::MAX).max(start);
                Some((clean(&title, self.privacy), summary, Some((start, end))))
            })
            .take(MAX_TASKS)
            .collect();
        if found.is_empty() {
            let title = short(&a.title, TITLE_CHARS);
            let title = if title.is_empty() {
                "Captured task".to_string()
            } else {
                title
            };
            found.push((title, None, None));
        }
        if found.len() == 1 {
            found[0].2 = None;
        }
        for (title, summary, span) in found {
            let task_id = self
                .db
                .create_task(&title, session.workspace_id.as_deref())?;
            state.tasks.push(TaskState {
                task_id,
                title,
                summary,
                span,
                created: true,
                steps: None,
                map: None,
                examples: None,
            });
        }
        Ok(())
    }

    async fn steps(
        &self,
        task: &TaskState,
        session: &Session,
        usage: &mut Usage,
    ) -> Result<Vec<StepOut>, StructureError> {
        let a = &session.assembled;
        let (_, template) = prompts::parts(prompts::STEPS);
        let timeline = a.timeline(task.span);
        let span = span_text(task.span);
        let user = prompts::render(
            template,
            &[
                ("task_title", task.title.as_str()),
                ("task_summary", task.summary.as_deref().unwrap_or("")),
                ("span", span.as_str()),
                ("timeline", timeline.as_str()),
            ],
        );
        let answer: StepsAnswer = self
            .call(
                "steps",
                prompts::STEPS,
                user,
                prompts::steps_schema(),
                STEPS_MAX_TOKENS,
                usage,
            )
            .await?;
        let mut dropped = 0usize;
        let steps: Vec<StepOut> = answer
            .steps
            .into_iter()
            .filter_map(|s| {
                let title = short(&clean(&s.title, self.privacy), TITLE_CHARS);
                let instruction = clean(&s.instruction, self.privacy);
                if title.is_empty() || instruction.is_empty() {
                    return None;
                }
                let evidence = Evidence {
                    frame_ids: known(s.frame_ids, &a.frame_ids, &mut dropped),
                    segment_ids: known(s.segment_ids, &a.segment_ids, &mut dropped),
                    document_ids: known(s.document_ids, &a.document_ids, &mut dropped),
                };
                Some(StepOut {
                    id: new_id(),
                    title,
                    instruction,
                    app: s
                        .app
                        .map(|x| short(&x, 80))
                        .filter(|x| !x.is_empty() && x != "null"),
                    is_decision: s.is_decision,
                    evidence,
                    inputs: labels(s.inputs, self.privacy),
                    outputs: labels(s.outputs, self.privacy),
                    open_questions: questions(s.open_questions, self.privacy),
                })
            })
            .take(MAX_STEPS)
            .collect();
        if dropped > 0 {
            tracing::info!(code = "EVIDENCE_IDS_DROPPED", count = dropped, "structure");
        }
        if steps.is_empty() {
            return Err(StructureError::Empty);
        }
        Ok(steps)
    }

    async fn process_map(
        &self,
        task: &TaskState,
        usage: &mut Usage,
    ) -> Result<MapOut, StructureError> {
        let steps = task.steps.as_deref().unwrap_or(&[]);
        let (_, template) = prompts::parts(prompts::PROCESS_MAP);
        let listing = step_listing(steps);
        let user = prompts::render(
            template,
            &[
                ("task_title", task.title.as_str()),
                ("steps", listing.as_str()),
            ],
        );
        let answer: map::MapAnswer = self
            .call(
                "process_map",
                prompts::PROCESS_MAP,
                user,
                prompts::process_map_schema(),
                MAP_MAX_TOKENS,
                usage,
            )
            .await?;
        Ok(map::clean(answer, steps, self.privacy))
    }

    async fn examples(
        &self,
        task: &TaskState,
        session: &Session,
        usage: &mut Usage,
    ) -> Result<Vec<ExampleOut>, StructureError> {
        let steps = task.steps.as_deref().unwrap_or(&[]);
        let (_, template) = prompts::parts(prompts::EXAMPLES);
        let listing = step_listing(steps);
        let timeline = session.assembled.timeline(task.span);
        let user = prompts::render(
            template,
            &[
                ("task_title", task.title.as_str()),
                ("steps", listing.as_str()),
                ("timeline", timeline.as_str()),
            ],
        );
        let answer: ExamplesAnswer = self
            .call(
                "examples",
                prompts::EXAMPLES,
                user,
                prompts::examples_schema(),
                EXAMPLES_MAX_TOKENS,
                usage,
            )
            .await?;
        let mut seen: HashSet<(String, String)> = HashSet::new();
        Ok(answer
            .examples
            .into_iter()
            .filter_map(|e| {
                let input = clean_block(&e.input, self.privacy);
                let expected_output = clean_block(&e.expected_output, self.privacy);
                if input.is_empty() || expected_output.is_empty() {
                    return None;
                }
                if !seen.insert((input.clone(), expected_output.clone())) {
                    return None;
                }
                let step_index = to_index(e.step_index).filter(|i| *i < steps.len());
                Some(ExampleOut {
                    step_index,
                    input,
                    expected_output,
                })
            })
            .take(MAX_EXAMPLES)
            .collect())
    }

    /// Writes every task's steps, map and examples, links the session and refreshes counts.
    fn finalize(&self, state: &JobState, session: &Session) -> Result<(), StructureError> {
        let provider = self.provider.kind().as_str();
        let model = self.provider.model().to_string();
        let sha = prompt_sha();
        let mut total_steps = 0u32;
        for (n, task) in state.tasks.iter().enumerate() {
            let steps = task.steps.as_deref().unwrap_or(&[]);
            total_steps = total_steps.saturating_add(steps.len() as u32);
            let rows: Vec<StepRow> = steps
                .iter()
                .enumerate()
                .map(|(i, s)| StepRow {
                    id: s.id.clone(),
                    task_id: task.task_id.clone(),
                    ordinal: i as u32,
                    title: s.title.clone(),
                    instruction: s.instruction.clone(),
                    app_name: s.app.clone(),
                    is_decision: s.is_decision,
                    evidence: s.evidence.clone(),
                    inputs: s.inputs.clone(),
                    outputs: s.outputs.clone(),
                    open_questions: s.open_questions.clone(),
                })
                .collect();
            self.db.replace_steps(&task.task_id, rows)?;
            if let Some(map) = &task.map {
                let (nodes, edges): (Vec<ProcessNodeRow>, Vec<ProcessEdgeRow>) = map.rows(steps);
                self.db.save_process_map(&task.task_id, nodes, edges)?;
            }
            let now = now_iso();
            let examples: Vec<ExampleRow> = task
                .examples
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|e| ExampleRow {
                    id: new_id(),
                    task_id: task.task_id.clone(),
                    session_id: Some(session.id.clone()),
                    step_id: e
                        .step_index
                        .and_then(|i| steps.get(i))
                        .map(|s| s.id.clone()),
                    input: e.input.clone(),
                    expected_output: e.expected_output.clone(),
                    origin: "capture".to_string(),
                    reviewed: false,
                    split: None,
                    excluded: false,
                    sha256: example_sha(&e.input, &e.expected_output),
                    created_at: now.clone(),
                })
                .collect();
            self.db.insert_examples(examples)?;
            if n == 0 {
                self.db.link_session_to_task(&session.id, &task.task_id)?;
            }
            if task.created {
                self.db.update_task(
                    &task.task_id,
                    TaskPatch {
                        summary: Some(task.summary.clone()),
                        ..Default::default()
                    },
                )?;
            }
            self.db
                .set_task_provenance(&task.task_id, provider, &model, &sha)?;
            self.db.refresh_task_counts(&task.task_id)?;
        }
        self.db.set_session_step_count(&session.id, total_steps)?;
        Ok(())
    }
}

// ---- helpers ----------------------------------------------------------------------------------

/// One structured-JSON call with one repair round when the answer is not valid JSON or
/// does not match the schema.
async fn call_json<T: DeserializeOwned>(
    provider: &dyn Provider,
    schema_name: &str,
    raw_prompt: &'static str,
    user: String,
    schema: serde_json::Value,
    max_tokens: u32,
    usage: &mut Usage,
) -> Result<T, StructureError> {
    let (system, _) = prompts::parts(raw_prompt);
    let req = JsonRequest {
        schema_name: schema_name.to_string(),
        system: system.to_string(),
        user,
        schema,
        max_tokens,
        temperature: TEMPERATURE,
        context: None,
    };
    call_request(provider, req, usage).await
}

/// What the one repair request adds to the end of the request's user text, when the answer was
/// not JSON or did not match the schema. It is the same every time, whatever the answer was, so a
/// plan can state it word for word before anything is sent (`card draft`'s does).
pub const REPAIR: &str = "\n\nYour previous answer could not be read as JSON that matches the \
                          schema. Answer again with only JSON that matches the schema.";

/// [`call_json`] of a request already made: once more with [`REPAIR`] added to its user text when
/// the answer cannot be read.
async fn call_request<T: DeserializeOwned>(
    provider: &dyn Provider,
    mut req: JsonRequest,
    usage: &mut Usage,
) -> Result<T, StructureError> {
    let user = req.user.clone();
    let schema_name = req.schema_name.clone();
    let schema_name = schema_name.as_str();
    let mut last = LlmError::Decode;
    for attempt in 0..2 {
        if attempt == 1 {
            req.user = format!("{user}{REPAIR}");
            tracing::info!(
                code = "STRUCTURE_REPAIR",
                schema = schema_name,
                why = %last,
                "structure"
            );
        }
        match provider.complete_json(&req).await {
            Ok(resp) => {
                *usage += resp.usage;
                match serde_json::from_value::<T>(resp.value) {
                    Ok(v) => return Ok(v),
                    Err(_) => last = LlmError::SchemaInvalid("/".to_string()),
                }
            }
            Err(e @ (LlmError::SchemaInvalid(_) | LlmError::Decode)) => last = e,
            Err(e) => return Err(StructureError::Llm(e)),
        }
    }
    Err(StructureError::Llm(last))
}

fn to_payload(state: &JobState) -> Result<serde_json::Value, StructureError> {
    serde_json::to_value(state).map_err(|_| StructureError::Invalid("job payload"))
}

fn approx(text: &str) -> u32 {
    cledion_llm::approx_tokens(text)
}

/// Hex sha256 of an example's input and expected output.
pub fn example_sha(input: &str, expected_output: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    h.update(b"\0");
    h.update(expected_output.as_bytes());
    hex::encode(h.finalize())
}

/// One line, trimmed, at most `max` characters (cut at a word when it can be).
fn short(s: &str, max: usize) -> String {
    let joined = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() <= max {
        return joined;
    }
    let cut: String = joined.chars().take(max).collect();
    match cut.rfind(' ') {
        Some(i) if i > max / 2 => cut[..i].trim_end().to_string(),
        _ => cut,
    }
}

/// One line, redacted again.
fn clean(s: &str, level: PrivacyLevel) -> String {
    let one = s.split_whitespace().collect::<Vec<_>>().join(" ");
    cledion_redact::redact_text(&one, level).text
}

/// Trimmed (line breaks kept), redacted again.
fn clean_block(s: &str, level: PrivacyLevel) -> String {
    cledion_redact::redact_text(s.trim(), level).text
}

fn labels(items: Vec<String>, level: PrivacyLevel) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let item = short(&clean(&item, level), 80);
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// At most three short questions, redacted, once each.
fn questions(items: Vec<String>, level: PrivacyLevel) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let item = short(&clean(&item, level), 160);
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    }
    out.truncate(3);
    out
}

/// Ids the session has, in the order given, once each; the model may write `{frame:ID}`.
fn known(ids: Vec<String>, have: &HashSet<String>, dropped: &mut usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in ids {
        let id = raw.trim().trim_start_matches('{').trim_end_matches('}');
        let id = id
            .strip_prefix("frame:")
            .or_else(|| id.strip_prefix("seg:"))
            .or_else(|| id.strip_prefix("doc:"))
            .unwrap_or(id)
            .trim();
        if have.contains(id) {
            if !out.iter().any(|o| o == id) {
                out.push(id.to_string());
            }
        } else {
            *dropped += 1;
        }
    }
    out
}

fn to_ms(v: Option<f64>) -> Option<u64> {
    v.filter(|x| x.is_finite() && *x >= 0.0).map(|x| x as u64)
}

fn to_index(v: Option<f64>) -> Option<usize> {
    v.filter(|x| x.is_finite() && *x >= 0.0 && x.fract() == 0.0)
        .map(|x| x as usize)
}

fn mmss(ms: u64) -> String {
    let s = ms / 1000;
    format!("{:02}:{:02}", s / 60, s % 60)
}

fn span_text(span: Option<(u64, u64)>) -> String {
    match span {
        None => "the whole recording".to_string(),
        Some((a, b)) if b == u64::MAX => format!("from {} to the end", mmss(a)),
        Some((a, b)) => format!("from {} to {}", mmss(a), mmss(b)),
    }
}

fn step_listing(steps: &[StepOut]) -> String {
    steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mut line = format!("{i}. ");
            if s.is_decision {
                line.push_str("[decision] ");
            }
            line.push_str(&s.title);
            line.push_str(" — ");
            line.push_str(&s.instruction);
            if let Some(app) = &s.app {
                line.push_str(&format!(" ({app})"));
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(short("  Check   the\nIBAN ", 60), "Check the IBAN");
        let long = "Compare the invoice amount with the purchase order amount in the ERP";
        let s = short(long, 60);
        assert!(s.chars().count() <= 60 && !s.ends_with(' '), "{s}");
        let have: HashSet<String> = ["a".to_string(), "b".to_string()].into();
        let mut dropped = 0;
        assert_eq!(
            known(
                vec!["{frame:a}".into(), "a".into(), "zz".into(), "seg:b".into()],
                &have,
                &mut dropped
            ),
            ["a", "b"]
        );
        assert_eq!(dropped, 1);
        assert_eq!(to_index(Some(2.0)), Some(2));
        assert_eq!(to_index(Some(-1.0)), None);
        assert_eq!(to_index(Some(1.5)), None);
        assert_eq!(span_text(Some((61_000, 125_000))), "from 01:01 to 02:05");
        assert_eq!(example_sha("a", "b").len(), 64);
        assert_ne!(example_sha("a", "b"), example_sha("ab", ""));
        assert_eq!(prompt_sha(), prompt_sha());
        assert_eq!(prompt_sha().len(), 64);
        assert_eq!(Stage::Steps.next(), Stage::ProcessMap);
        assert_eq!(
            serde_json::to_string(&Stage::ProcessMap).unwrap(),
            "\"process_map\""
        );
    }

    #[test]
    fn error_codes() {
        assert_eq!(StructureError::NotReviewed.code(), "SESSION_NOT_KEPT");
        assert_eq!(
            StructureError::Llm(LlmError::SchemaInvalid("/x".into())).code(),
            "LLM_SCHEMA_INVALID"
        );
        assert_eq!(StructureError::Invalid("x").code(), "INVALID");
    }
}
