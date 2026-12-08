use cledion_audit::labels::LabelsError;
use cledion_audit::VerdictError;
use cledion_datasets::testset::TestSetError;
use cledion_db::DbError;
use cledion_traces::TraceError;

/// Why the engine refused or failed. Every variant has a short code; no message carries content,
/// and no error keeps a source that could.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// Only the store error's code is kept: SQLite's text may quote stored values.
    #[error("the local store refused the request")]
    Db { code: &'static str },
    #[error(transparent)]
    Trace(#[from] TraceError),
    #[error(transparent)]
    TestSet(#[from] TestSetError),
    #[error("{message}")]
    Refused { code: &'static str, message: String },
}

impl EngineError {
    pub(crate) fn refused(code: &'static str, message: impl Into<String>) -> Self {
        EngineError::Refused {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            EngineError::Db { code } => code,
            EngineError::Trace(e) => e.code(),
            EngineError::TestSet(e) => e.code(),
            EngineError::Refused { code, .. } => code,
        }
    }
}

impl From<DbError> for EngineError {
    fn from(e: DbError) -> Self {
        EngineError::Db { code: db_code(&e) }
    }
}

/// A predictions error keeps its code and a fixed message: serde_json's text quotes the value
/// it could not read, which may be a model's answer to a company's case.
impl From<LabelsError> for EngineError {
    fn from(e: LabelsError) -> Self {
        let message = match e {
            LabelsError::Invalid(_) => "the predictions file is not valid",
            LabelsError::BadLine(_) => "a predictions line is not valid",
        };
        EngineError::refused(e.code(), message)
    }
}

/// A verdict error keeps a fixed message, for the same reason.
/// The engine keeps its own upper-snake codes here, not the reader's lower-snake ones.
impl From<VerdictError> for EngineError {
    fn from(e: VerdictError) -> Self {
        let (code, message) = match e {
            VerdictError::Invalid(_) => ("VERDICT_INVALID", "the file is not a verdict"),
            VerdictError::OtherProcess => (
                "VERDICT_OTHER_PROCESS",
                "the verdict is for a different process",
            ),
        };
        EngineError::refused(code, message)
    }
}

/// The stable code of a store error.
pub fn db_code(e: &DbError) -> &'static str {
    match e {
        DbError::WrongKey => "DB_WRONG_KEY",
        DbError::BadKey => "DB_BAD_KEY",
        DbError::Sqlite(_) => "DB_SQLITE",
        DbError::Migration(_) => "DB_MIGRATION",
        DbError::Io(_) => "DB_IO",
        DbError::Json(_) => "DB_JSON",
        DbError::Corrupt(_) => "DB_CORRUPT",
        DbError::NotFound(_) => "DB_NOT_FOUND",
        DbError::Invalid(_) => "DB_INVALID",
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use cledion_audit::labels;
    use serde_json::{json, Value};

    use super::*;
    use crate::Engine;

    const PROBE: &str = "PROBE-CASE-TEXT";
    const GOLDEN_1_1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/golden/1.1");

    fn shows_no_probe(e: &EngineError) {
        for shown in [e.to_string(), format!("{e:?}"), format!("{e:#?}")] {
            assert!(!shown.contains(PROBE), "{shown}");
        }
    }

    fn verdict_with_probe() -> Value {
        let mut verdict: Value = serde_json::from_slice(
            &std::fs::read(Path::new(GOLDEN_1_1).join("verdict.json")).unwrap(),
        )
        .unwrap();
        verdict["verdict"] = json!(PROBE);
        verdict
    }

    #[test]
    fn errors_of_files_keep_their_code_and_never_the_files_values() {
        let line = format!(r#"{{"case_id":"c1","system":"live","repeat":"{PROBE}"}}"#);
        let raw = labels::parse_line(&line).unwrap_err();
        assert!(raw.to_string().contains(PROBE), "serde quotes the value");
        let e = EngineError::from(raw);
        assert_eq!(e.code(), "PREDICTIONS_LINE_INVALID");
        shows_no_probe(&e);

        let raw = cledion_audit::parse(verdict_with_probe().to_string().as_bytes()).unwrap_err();
        assert!(
            !raw.to_string().contains(PROBE),
            "the reader quotes no value"
        );
        let e = EngineError::from(raw);
        assert_eq!(e.code(), "VERDICT_INVALID");
        shows_no_probe(&e);
    }

    #[test]
    fn imports_refuse_without_quoting_the_files() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(
            &dir.path().join("store.db"),
            &"cd".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        let answers = dir.path().join("answers");
        std::fs::create_dir_all(&answers).unwrap();
        let head = json!({
            "schema_version": "1.1.0",
            "kind": "cledion.predictions_manifest",
            "format": "cledion.prediction.v1",
            "process_key": "prompt:invoice-extract",
            "test_set": {},
            "systems": PROBE,
            "to_settle": [],
            "to_settle_candidate": null
        });
        std::fs::write(answers.join("predictions.json"), head.to_string()).unwrap();
        let e = engine
            .import_predictions("prompt:invoice-extract", &answers)
            .unwrap_err();
        assert_eq!(e.code(), "PREDICTIONS_INVALID");
        shows_no_probe(&e);

        let file = dir.path().join("verdict.json");
        std::fs::write(&file, verdict_with_probe().to_string()).unwrap();
        let e = engine
            .import_verdict("prompt:invoice-extract", &file)
            .unwrap_err();
        assert_eq!(e.code(), "VERDICT_INVALID");
        shows_no_probe(&e);
    }
}
