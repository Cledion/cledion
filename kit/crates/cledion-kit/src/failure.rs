//! Why a command did not finish: refused (exit 1), a wrong call (exit 2) or a bug (exit 4).

use cledion_engine::EngineError;

pub const EXIT_REFUSED: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_UNEXPECTED: i32 = 4;
pub const EXIT_INTERRUPTED: i32 = 130;

// Messages are fixed sentences, paths and counts: never a value read from a trace, a key or a
// file.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error("{message}")]
    Refused { code: String, message: String },
    #[error("{message}")]
    Usage { code: String, message: String },
    /// A bug: only its kind is named.
    #[error("unexpected error ({kind})")]
    Unexpected { kind: &'static str },
}

impl Failure {
    pub fn exit(&self) -> i32 {
        match self {
            Failure::Refused { .. } => EXIT_REFUSED,
            Failure::Usage { .. } => EXIT_USAGE,
            Failure::Unexpected { .. } => EXIT_UNEXPECTED,
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Failure::Refused { code, .. } | Failure::Usage { code, .. } => code,
            Failure::Unexpected { .. } => "unexpected",
        }
    }
}

/// A code as it leaves the tool: lower snake case, the engine's codes included.
pub fn code_of(raw: &str) -> String {
    raw.to_ascii_lowercase()
}

pub fn refused(code: &str, message: impl Into<String>) -> Failure {
    Failure::Refused {
        code: code_of(code),
        message: message.into(),
    }
}

pub fn usage(code: &str, message: impl Into<String>) -> Failure {
    Failure::Usage {
        code: code_of(code),
        message: message.into(),
    }
}

/// A file or folder the tool writes could not be written.
pub fn cannot_write(what: &str) -> impl FnOnce(std::io::Error) -> Failure + '_ {
    move |_| refused("write_failed", format!("{what} cannot be written"))
}

/// A file the tool reads could not be read.
pub fn cannot_read(what: &str) -> impl FnOnce(std::io::Error) -> Failure + '_ {
    move |_| refused("read_failed", format!("{what} cannot be read"))
}

impl From<EngineError> for Failure {
    fn from(e: EngineError) -> Self {
        refused(e.code(), e.to_string())
    }
}

pub type Outcome<T> = Result<T, Failure>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_engine_code_leaves_in_lower_case() {
        let e = Failure::from(EngineError::Refused {
            code: "CONSENT_REQUIRED",
            message: "x".into(),
        });
        assert_eq!(e.code(), "consent_required");
        assert_eq!(refused("PULL_TAKEN_OVER", "x").code(), "pull_taken_over");
        assert_eq!(usage("Key_Env_Invalid", "x").code(), "key_env_invalid");
    }
}
