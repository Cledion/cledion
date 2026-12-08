//! Rows that cross IPC to the UI. Strict (`deny_unknown_fields`) and versioned like every other
//! record. Nothing here puts a person id next to a measure.

use cledion_schemas::Plan;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyLevel {
    Standard,
    Strict,
}

/// Whether a read stores the calls' prompt and answer content (`audit.toml`'s `content`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StoredContent {
    /// Instructions, input, tools and output are stored as the redactor left them.
    Redacted,
    /// None of them is stored: the four columns stay null.
    None,
}

/// Where a read stands: under way, done, failed part way, or abandoned (found under way when
/// another read took its source over).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReadStatus {
    Reading,
    Done,
    Failed,
    Abandoned,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaptureScope {
    Window,
    Apps,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Anthropic,
    Openai,
    Ollama,
    Llamacpp,
    Company,
}

/// The singleton settings row.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppSettings {
    pub schema_version: String,
    pub device_id: String,
    pub account_id: Option<String>,
    pub active_workspace_id: Option<String>,
    pub consent_version_seen: Option<String>,
    pub privacy_level: PrivacyLevel,
    pub capture_scope_default: CaptureScope,
    pub documents_enabled: bool,
    pub clicks_enabled: bool,
    pub launch_at_login: bool,
    pub show_menu_bar: bool,
    pub record_shortcut: String,
    pub locale: String,
    pub theme: Theme,
}

/// A partial update of [`AppSettings`]: absent fields keep their value. The nullable fields take
/// an explicit `null` to clear (`"account_id": null`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettingsPatch {
    #[serde(
        default,
        deserialize_with = "deserialize_some",
        skip_serializing_if = "Option::is_none"
    )]
    pub account_id: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_some",
        skip_serializing_if = "Option::is_none"
    )]
    pub active_workspace_id: Option<Option<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_some",
        skip_serializing_if = "Option::is_none"
    )]
    pub consent_version_seen: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_level: Option<PrivacyLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_scope_default: Option<CaptureScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documents_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clicks_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_at_login: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_menu_bar: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_shortcut: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<Theme>,
}

/// A present field, even when its value is `null`: `Some(None)` clears, absent keeps.
fn deserialize_some<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A workspace this device belongs to, as cached from the cloud.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRow {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub plan: Plan,
    /// ISO-8601 UTC, when the plan was last fetched from the cloud.
    pub plan_fetched_at: Option<String>,
    /// `owner`, `admin` or `member`.
    pub role: String,
    pub sync_task_metadata: bool,
    pub member_count: u32,
}

/// A model provider credential. The secret lives in the Keychain under `keychain_ref` and is
/// never in this row.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyRow {
    pub schema_version: String,
    pub id: String,
    pub provider: Provider,
    pub label: String,
    pub keychain_ref: String,
    pub base_url: Option<String>,
    /// ISO-8601 UTC.
    pub created_at: String,
}

// ---- capture rows ----------------------------------------------------------------------

/// The life of a `capture_session` row.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Recording,
    Paused,
    Review,
    Kept,
    Discarded,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    Keyframe,
    Click,
}

/// What a `redaction_record` row is about.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RedactionTarget {
    Frame,
    TranscriptSegment,
    Document,
    Event,
}

/// One user-started recording. Counts and `apps` are derived from the child tables by
/// `Db::refresh_session_counts`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CaptureSessionRow {
    pub schema_version: String,
    pub id: String,
    pub workspace_id: Option<String>,
    pub task_id: Option<String>,
    pub task_title: String,
    pub scope: CaptureScope,
    pub mic_enabled: bool,
    pub documents_enabled: bool,
    pub status: SessionStatus,
    pub redaction_status: cledion_schemas::RedactionStatus,
    /// ISO-8601 UTC.
    pub started_at: String,
    pub ended_at: Option<String>,
    pub duration_seconds: u32,
    pub step_count: u32,
    pub frame_count: u32,
    pub event_count: u32,
    pub segment_count: u32,
    pub document_count: u32,
    pub redaction_count: u32,
    pub apps: Vec<String>,
    pub paused_reason_codes: Vec<String>,
}

/// A sealed picture on disk; never the bytes. `ocr_text` is already redacted.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FrameRow {
    pub schema_version: String,
    pub id: String,
    pub session_id: String,
    pub ordinal: u32,
    /// ISO-8601 UTC.
    pub captured_at: String,
    pub kind: FrameKind,
    /// Relative to the frames directory.
    pub file_path: String,
    pub file_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub app_name: Option<String>,
    pub window_title: Option<String>,
    pub bundle_id: Option<String>,
    pub sha256: Option<String>,
    pub redacted: bool,
    pub phash: Option<String>,
    pub ocr_text: Option<String>,
    pub redaction_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EventRow {
    pub schema_version: String,
    pub id: String,
    pub session_id: String,
    pub ordinal: u32,
    /// ISO-8601 UTC.
    pub at: String,
    /// `app_activated`, `title_changed`, `document_opened`, `pause`, `resume`, `stop`.
    pub kind: String,
    pub app_name: Option<String>,
    /// JSON object; titles inside are redacted.
    pub payload: serde_json::Value,
}

/// Narration text, redacted; the audio it came from is gone.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TranscriptSegmentRow {
    pub schema_version: String,
    pub id: String,
    pub session_id: String,
    pub ordinal: u32,
    pub started_ms: u64,
    pub ended_ms: u64,
    pub text: String,
    pub redacted: bool,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DocumentRow {
    pub schema_version: String,
    pub id: String,
    pub session_id: String,
    /// ISO-8601 UTC.
    pub captured_at: String,
    pub app_name: Option<String>,
    pub title: Option<String>,
    /// The file extension (`pdf`, `docx`, …).
    pub kind: String,
    /// Empty when the text is inline in `text`.
    pub text_path: String,
    pub text_bytes: u64,
    /// Of the file on disk.
    pub sha256: Option<String>,
    pub redacted: bool,
    /// Redacted text, inline.
    pub text: Option<String>,
    pub mime: Option<String>,
    /// `extracted`, `unsupported` or `failed`.
    pub status: String,
}

/// A code and a count: never the redacted content.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RedactionRecordRow {
    pub schema_version: String,
    pub id: String,
    pub session_id: String,
    pub target_kind: RedactionTarget,
    pub target_id: String,
    pub code: String,
    pub count: u32,
    /// ISO-8601 UTC.
    pub created_at: String,
}

/// Everything the review screen needs about one session; frame bytes stay on disk.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SessionRecords {
    pub session: CaptureSessionRow,
    pub frames: Vec<FrameRow>,
    pub events: Vec<EventRow>,
    pub segments: Vec<TranscriptSegmentRow>,
    pub documents: Vec<DocumentRow>,
    /// Redaction code → summed count over the session.
    pub redaction_counts: std::collections::BTreeMap<String, u32>,
}

// ---- structure rows --------------------------------------------------------------------

/// What a step was read from: ids of frames, transcript segments and documents of the
/// captured sessions. Ids only, never content.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub frame_ids: Vec<String>,
    pub segment_ids: Vec<String>,
    pub document_ids: Vec<String>,
}

/// One step of a task, in order.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepRow {
    pub id: String,
    pub task_id: String,
    pub ordinal: u32,
    /// Sentence case, short.
    pub title: String,
    /// Imperative.
    pub instruction: String,
    pub app_name: Option<String>,
    pub is_decision: bool,
    pub evidence: Evidence,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    /// What the capture did not show and someone should confirm ("Still to confirm").
    #[serde(default)]
    pub open_questions: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Start,
    End,
    Step,
    Decision,
    Subprocess,
}

/// A node of the latest process map of a task.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessNodeRow {
    pub id: String,
    pub kind: NodeKind,
    pub step_id: Option<String>,
    pub label: String,
    pub ordinal: u32,
    /// Layout position in the editor; `None` until laid out.
    pub x: Option<f64>,
    pub y: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProcessEdgeRow {
    pub id: String,
    pub from_node_id: String,
    pub to_node_id: String,
    /// The branch label leaving a decision (`yes`, `amount differs`, …).
    pub condition: Option<String>,
    #[serde(default)]
    pub kind: EdgeKind,
}

/// `Loop` is a send-back to an earlier step (sent back for more context, a correction).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    #[default]
    Flow,
    Loop,
}

impl EdgeKind {
    pub fn as_db(self) -> &'static str {
        match self {
            EdgeKind::Flow => "flow",
            EdgeKind::Loop => "loop",
        }
    }
    pub fn from_db(s: &str) -> EdgeKind {
        if s == "loop" {
            EdgeKind::Loop
        } else {
            EdgeKind::Flow
        }
    }
}

/// Which part of a dataset an example belongs to.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Split {
    Train,
    HeldOut,
}

impl Split {
    pub fn as_db(self) -> &'static str {
        match self {
            Split::Train => "train",
            Split::HeldOut => "held_out",
        }
    }
    pub fn from_db(s: &str) -> Option<Split> {
        match s {
            "train" => Some(Split::Train),
            "held_out" => Some(Split::HeldOut),
            _ => None,
        }
    }
}

/// How a dataset splits its examples: 80/20, 90/10 by a seeded hash, or only by hand.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SplitRule {
    #[default]
    P80,
    P90,
    Manual,
}

impl SplitRule {
    pub fn as_db(self) -> &'static str {
        match self {
            SplitRule::P80 => "p80",
            SplitRule::P90 => "p90",
            SplitRule::Manual => "manual",
        }
    }
    pub fn from_db(s: &str) -> SplitRule {
        match s {
            "p90" => SplitRule::P90,
            "manual" => SplitRule::Manual,
            _ => SplitRule::P80,
        }
    }
}

/// One dataset per task.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DatasetRow {
    pub id: String,
    pub task_id: String,
    pub name: String,
    pub split_rule: SplitRule,
    /// ISO-8601 UTC.
    pub created_at: String,
}

/// A frozen version of a dataset: the examples it holds and its manifest (JSON text, written
/// verbatim on every export so re-exports are byte-identical).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DatasetVersionRow {
    pub id: String,
    pub dataset_id: String,
    pub version: u32,
    pub example_ids: Vec<String>,
    pub manifest: String,
    pub export_path: Option<String>,
    /// ISO-8601 UTC.
    pub created_at: String,
}

/// An input → expected output pair of a task.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExampleRow {
    pub id: String,
    pub task_id: String,
    pub session_id: Option<String>,
    pub step_id: Option<String>,
    pub input: String,
    pub expected_output: String,
    /// `capture`, `manual`, `synthetic` or `demo`.
    pub origin: String,
    pub reviewed: bool,
    /// A split chosen by hand; `None` follows the dataset's rule.
    #[serde(default)]
    pub split: Option<Split>,
    /// Left out of every dataset version.
    #[serde(default)]
    pub excluded: bool,
    /// Hex sha256 of the input and the expected output.
    pub sha256: String,
    /// ISO-8601 UTC.
    pub created_at: String,
}

/// Everything the task screen shows: the task, its steps, the latest process map, the
/// sessions it was captured in and its examples.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TaskDetail {
    pub task: cledion_schemas::TaskSummary,
    pub summary: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub steps: Vec<StepRow>,
    pub nodes: Vec<ProcessNodeRow>,
    pub edges: Vec<ProcessEdgeRow>,
    pub sessions: Vec<cledion_schemas::CaptureSummary>,
    pub examples: Vec<ExampleRow>,
}

/// A partial update of a task: absent fields keep their value; `"summary": null` clears.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaskPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_some",
        skip_serializing_if = "Option::is_none"
    )]
    pub summary: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<cledion_schemas::TaskStatus>,
}

/// A background job (structuring, export, model fit). `payload` holds the job's own state;
/// codes and ids only in `error_code`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JobRow {
    pub id: String,
    pub kind: String,
    /// `queued`, `running`, `done`, `failed` or `cancelled`.
    pub status: String,
    pub target_id: Option<String>,
    pub payload: serde_json::Value,
    pub attempts: u32,
    pub error_code: Option<String>,
    /// ISO-8601 UTC.
    pub created_at: String,
    pub updated_at: String,
}

/// Text ↔ enum for the columns with a CHECK constraint.
pub(crate) trait DbText: Sized {
    fn as_db(&self) -> &'static str;
    fn from_db(s: &str) -> Option<Self>;
}

macro_rules! db_text {
    ($ty:ty { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl DbText for $ty {
            fn as_db(&self) -> &'static str {
                match self { $(Self::$variant => $text,)+ }
            }
            fn from_db(s: &str) -> Option<Self> {
                match s { $($text => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

db_text!(PrivacyLevel { Standard => "standard", Strict => "strict" });
db_text!(CaptureScope { Window => "window", Apps => "apps" });
db_text!(StoredContent { Redacted => "redacted", None => "none" });
db_text!(ReadStatus {
    Reading => "reading",
    Done => "done",
    Failed => "failed",
    Abandoned => "abandoned",
});
db_text!(Theme { System => "system", Light => "light", Dark => "dark" });
db_text!(Provider {
    Anthropic => "anthropic",
    Openai => "openai",
    Ollama => "ollama",
    Llamacpp => "llamacpp",
    Company => "company",
});
db_text!(Plan { Basic => "basic", Plus => "plus", Group => "group" });
db_text!(SessionStatus {
    Recording => "recording",
    Paused => "paused",
    Review => "review",
    Kept => "kept",
    Discarded => "discarded",
});
db_text!(FrameKind { Keyframe => "keyframe", Click => "click" });
db_text!(NodeKind {
    Start => "start",
    End => "end",
    Step => "step",
    Decision => "decision",
    Subprocess => "subprocess",
});
db_text!(RedactionTarget {
    Frame => "frame",
    TranscriptSegment => "transcript_segment",
    Document => "document",
    Event => "event",
});
db_text!(cledion_schemas::TaskStatus { Draft => "draft", Reviewed => "reviewed", Archived => "archived" });
db_text!(cledion_schemas::RedactionStatus {
    Redacting => "redacting",
    Redacted => "redacted",
    AwaitingReview => "awaiting_review",
    Approved => "approved",
    NeedsAttention => "needs_attention",
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_distinguishes_absent_from_null() {
        let p: SettingsPatch = serde_json::from_str(r#"{"account_id": null}"#).unwrap();
        assert_eq!(p.account_id, Some(None));
        assert_eq!(p.active_workspace_id, None);
        let p: SettingsPatch =
            serde_json::from_str(r#"{"account_id": "acc_1", "theme": "dark"}"#).unwrap();
        assert_eq!(p.account_id, Some(Some("acc_1".into())));
        assert_eq!(p.theme, Some(Theme::Dark));
        assert!(serde_json::from_str::<SettingsPatch>(r#"{"wpm": 1}"#).is_err());
    }

    #[test]
    fn enums_round_trip_db_text() {
        for p in [
            Provider::Anthropic,
            Provider::Openai,
            Provider::Ollama,
            Provider::Llamacpp,
            Provider::Company,
        ] {
            assert_eq!(Provider::from_db(p.as_db()), Some(p));
        }
        assert_eq!(Theme::from_db("nope"), None);
    }
}
