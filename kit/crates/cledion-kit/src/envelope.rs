//! The one JSON object a command prints with `--json`: the Python CLI's `cledion.cli.v1`.

use serde_json::{json, Value};

use crate::failure::{EXIT_INTERRUPTED, EXIT_REFUSED, EXIT_UNEXPECTED, EXIT_USAGE};

pub const JSON_FORMAT: &str = "cledion.cli.v1";

/// What each exit code means, as the Python CLI's `EXIT_CODES` words it.
fn meaning(exit: i32) -> (&'static str, &'static str) {
    match exit {
        EXIT_REFUSED => (
            "refused",
            "refused, or the answer is no: problems found, an input refused, a gate not met",
        ),
        EXIT_USAGE => (
            "usage",
            "the call itself is wrong: a usage error, a setting out of range, a wrong place",
        ),
        EXIT_UNEXPECTED => (
            "unexpected",
            "an unexpected error (a bug): its type is named, never its text",
        ),
        EXIT_INTERRUPTED => ("interrupted", "interrupted (Ctrl-C)"),
        _ => ("refused", "the command ended with its own code"),
    }
}

/// How a run ended, for the envelope.
pub enum Ended<'a> {
    Done(&'a Value),
    /// Text the command printed without a result of its own (`--help`, `--version`).
    Printed(&'a [String]),
    Failed {
        exit: i32,
        /// Empty: the exit code's name.
        code: &'a str,
        /// For exit 4: the error's kind.
        kind: Option<&'a str>,
        reason: Option<&'a str>,
    },
}

/// The envelope. Keys are in sorted order, as `json.dumps(..., sort_keys=True)` writes them.
pub fn envelope(command: &str, argv: &[String], ended: Ended<'_>) -> Value {
    let (exit, result, lines, error) = match ended {
        Ended::Done(result) => (0, result.clone(), Vec::new(), Value::Null),
        Ended::Printed(lines) => (0, Value::Null, lines.to_vec(), Value::Null),
        Ended::Failed {
            exit,
            code,
            kind,
            reason,
        } => {
            let (name, message) = meaning(exit);
            let code = if code.is_empty() { name } else { code };
            let error = match kind {
                Some(kind) => json!({"code": code, "exit": exit, "message": message, "type": kind}),
                None => json!({"code": code, "exit": exit, "message": message}),
            };
            let lines = reason.map(|r| vec![r.to_string()]).unwrap_or_default();
            (exit, Value::Null, lines, error)
        }
    };
    json!({
        "argv": argv,
        "cledion": env!("CARGO_PKG_VERSION"),
        "command": command,
        "error": error,
        "exit": exit,
        "format": JSON_FORMAT,
        "lines": lines,
        "ok": exit == 0,
        "result": result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_done_run_carries_its_result_and_no_error() {
        let argv = vec!["map".to_string(), "--dir".into(), "a".into()];
        let v = envelope("map", &argv, Ended::Done(&json!({"processes": 2})));
        assert_eq!(v["format"], "cledion.cli.v1");
        assert_eq!(v["ok"], true);
        assert_eq!(v["exit"], 0);
        assert_eq!(v["result"]["processes"], 2);
        assert_eq!(v["error"], Value::Null);
        assert_eq!(v["lines"], json!([]));
        assert_eq!(v["argv"], json!(["map", "--dir", "a"]));
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn a_failed_run_names_its_code_what_the_exit_means_and_its_reason() {
        let v = envelope(
            "freeze",
            &[],
            Ended::Failed {
                exit: 1,
                code: "test_set_too_small",
                kind: None,
                reason: Some("120 usable cases; a test set needs 300"),
            },
        );
        assert_eq!(v["ok"], false);
        assert_eq!(v["result"], Value::Null);
        assert_eq!(v["error"]["code"], "test_set_too_small");
        assert_eq!(v["error"]["exit"], 1);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("refused"));
        assert!(v["error"].get("type").is_none());
        assert_eq!(
            v["lines"],
            json!(["120 usable cases; a test set needs 300"])
        );

        let v = envelope(
            "map",
            &[],
            Ended::Failed {
                exit: 4,
                code: "",
                kind: Some("panic"),
                reason: None,
            },
        );
        assert_eq!(v["error"]["code"], "unexpected");
        assert_eq!(v["error"]["type"], "panic");
        assert_eq!(v["lines"], json!([]));
    }

    #[test]
    fn printed_help_goes_into_lines_with_exit_0() {
        let help = vec!["Usage: cledion-audit map".to_string()];
        let v = envelope("map", &[], Ended::Printed(&help));
        assert_eq!(v["exit"], 0);
        assert_eq!(v["result"], Value::Null);
        assert_eq!(v["lines"], json!(["Usage: cledion-audit map"]));
    }
}
