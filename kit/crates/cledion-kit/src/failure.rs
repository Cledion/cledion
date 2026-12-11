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
    Refused {
        code: String,
        message: String,
        /// What a program reads beside the reason (`error.details`): codes and numbers only.
        details: Option<Details>,
    },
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

    /// `error.details` as the envelope gives it, when the refusal has any.
    pub fn details(&self) -> Option<serde_json::Value> {
        match self {
            Failure::Refused {
                details: Some(d), ..
            } => Some(serde_json::json!({"os_error": d.os_error, "kind": d.kind})),
            _ => None,
        }
    }
}

/// The system's error behind a refusal, as codes: its number (`os_error`, none when the error
/// has none) and its kind, never a path or a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Details {
    pub os_error: Option<i32>,
    pub kind: &'static str,
}

impl Details {
    pub fn of(e: &std::io::Error) -> Details {
        Details {
            os_error: e.raw_os_error(),
            kind: io_kind(e),
        }
    }
}

/// An I/O error's kind as a code. Windows' 5 and 32, what a file another program holds gives,
/// are named apart: Rust has no kind of its own for 32.
fn io_kind(e: &std::io::Error) -> &'static str {
    use std::io::ErrorKind as K;
    match e.raw_os_error() {
        Some(5) if cfg!(windows) => return "access_denied",
        Some(32) if cfg!(windows) => return "sharing_violation",
        _ => {}
    }
    match e.kind() {
        K::NotFound => "not_found",
        K::PermissionDenied => "permission_denied",
        K::AlreadyExists => "already_exists",
        K::InvalidInput => "invalid_input",
        K::InvalidData => "invalid_data",
        K::TimedOut => "timed_out",
        K::Interrupted => "interrupted",
        K::Unsupported => "unsupported",
        K::OutOfMemory => "out_of_memory",
        K::WriteZero => "write_zero",
        K::UnexpectedEof => "unexpected_eof",
        K::StorageFull => "storage_full",
        K::ReadOnlyFilesystem => "read_only_filesystem",
        K::ResourceBusy => "resource_busy",
        K::NotADirectory => "not_a_directory",
        K::IsADirectory => "is_a_directory",
        K::DirectoryNotEmpty => "directory_not_empty",
        _ => "other",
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
        details: None,
    }
}

pub fn usage(code: &str, message: impl Into<String>) -> Failure {
    Failure::Usage {
        code: code_of(code),
        message: message.into(),
    }
}

/// A file or folder the tool writes could not be written; the reason ends with the system's
/// error code (a code, never more), which says why: on Windows 5 is access denied and 32 a file
/// another program holds. `error.details` gives the code and its kind ([`Details`]).
pub fn cannot_write(what: &str) -> impl FnOnce(std::io::Error) -> Failure + '_ {
    move |e| Failure::Refused {
        code: "write_failed".to_string(),
        message: format!("{what} cannot be written{}", os_code(&e)),
        details: Some(Details::of(&e)),
    }
}

/// A `write_failed` whose reason the caller words (it should end with [`os_code`]), with the
/// system's error in `error.details`, as [`cannot_write`] gives it.
pub fn write_failed(message: impl Into<String>, e: &std::io::Error) -> Failure {
    Failure::Refused {
        code: "write_failed".to_string(),
        message: message.into(),
        details: Some(Details::of(e)),
    }
}

/// An error's system code as a refusal gives it, ` (OS error 32)`; nothing when it has none.
pub fn os_code(e: &std::io::Error) -> String {
    e.raw_os_error()
        .map_or_else(String::new, |code| format!(" (OS error {code})"))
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
