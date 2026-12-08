//! Record formats of the Cledion platform.
//!
//! Every record carries a `schema_version` (semver). A reader accepts major N and the one
//! before; a minor
//! bump is additive only. Models are strict: unknown fields are refused (`deny_unknown_fields`).
//! Nothing here holds a person id next to a measure: subjects are
//! workspaces, tasks, captures, examples and models.

pub mod fixtures;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The record formats version this crate writes.
pub const SCHEMA_VERSION: &str = "0.1.0";

/// True when a record written at `written` can be read by a reader at `reader`: same major, or
/// the major just before it.
pub fn is_readable(written: &str, reader: &str) -> bool {
    let (Ok(w), Ok(r)) = (
        semver::Version::parse(written),
        semver::Version::parse(reader),
    ) else {
        return false;
    };
    w.major == r.major || w.major.checked_add(1) == Some(r.major)
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppInfo {
    pub version: String,
    pub platform: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Plan {
    Basic,
    Plus,
    Group,
}

/// What the Home screen shows about the workspace. Counts of things, never of people's work.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSummary {
    pub schema_version: String,
    pub workspace_name: String,
    pub plan: Plan,
    pub member_count: u32,
    pub tasks_taught: u32,
    pub captures_this_month: u32,
    pub examples_ready: u32,
    pub examples_needed: u32,
    /// Bytes used by encrypted captures on this computer.
    pub local_storage_bytes: u64,
    pub setup: SetupProgress,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetupProgress {
    pub signed_in: bool,
    pub permissions_granted: bool,
    pub model_available: bool,
    pub first_task_recorded: bool,
    pub team_invited: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RedactionStatus {
    Redacting,
    Redacted,
    AwaitingReview,
    Approved,
    NeedsAttention,
}

/// One recorded session, as the Captures list shows it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CaptureSummary {
    pub schema_version: String,
    pub id: String,
    pub task_title: String,
    /// ISO-8601 UTC.
    pub started_at: String,
    pub duration_seconds: u32,
    pub step_count: u32,
    pub apps: Vec<String>,
    pub status: RedactionStatus,
    pub redaction_count: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Draft,
    Reviewed,
    Archived,
}

/// A structured task, as the Tasks list shows it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TaskSummary {
    pub schema_version: String,
    pub id: String,
    pub title: String,
    pub status: TaskStatus,
    pub step_count: u32,
    pub decision_count: u32,
    pub capture_count: u32,
    pub example_count: u32,
    /// The best measured fit on this task's held-out examples, if any model was measured.
    pub best_fit: Option<ModelFit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelFit {
    pub model_id: String,
    pub score: f32,
    pub n: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_same_and_previous_major() {
        assert!(is_readable("1.4.0", "1.0.0"));
        assert!(is_readable("1.4.0", "2.0.0"));
        assert!(!is_readable("1.4.0", "3.0.0"));
        assert!(!is_readable("nonsense", "1.0.0"));
        let max = format!("{}.0.0", u64::MAX);
        assert!(!is_readable(&max, "0.1.0"));
        assert!(is_readable(&max, &max));
    }

    #[test]
    fn unknown_fields_are_refused() {
        let json = r#"{"version":"0.1.0","platform":"macos","wpm":120}"#;
        assert!(serde_json::from_str::<AppInfo>(json).is_err());
    }

    #[test]
    fn fixtures_round_trip() {
        for c in fixtures::captures() {
            let s = serde_json::to_string(&c).unwrap();
            assert_eq!(serde_json::from_str::<CaptureSummary>(&s).unwrap(), c);
        }
        let schema = schemars::schema_for!(TaskSummary);
        assert!(serde_json::to_string(&schema).unwrap().contains("best_fit"));
    }
}
