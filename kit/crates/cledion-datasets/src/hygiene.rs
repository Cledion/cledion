//! Checks that keep bad examples out of a dataset. An example with any issue is not ready.

use std::collections::{HashMap, HashSet};

use cledion_db::types::ExampleRow;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Inputs shorter than this many characters teach a model nothing.
pub const MIN_INPUT_CHARS: usize = 3;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    /// The input or the expected output is blank.
    Empty,
    /// The input is shorter than [`MIN_INPUT_CHARS`].
    TooShort,
    /// Another example (earlier) has the same input once case and spacing are ignored.
    Duplicate,
    /// The expected output looks like JSON (starts with `{` or `[`) but does not parse.
    InvalidJson,
}

fn normalise(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Issues per example id; examples without issues are absent. Excluded examples are not
/// checked and never make another one a duplicate.
pub fn check(examples: &[ExampleRow]) -> HashMap<String, Vec<Issue>> {
    let mut out: HashMap<String, Vec<Issue>> = HashMap::new();
    let mut ordered: Vec<&ExampleRow> = examples.iter().filter(|e| !e.excluded).collect();
    ordered.sort_by(|a, b| (&a.created_at, &a.id).cmp(&(&b.created_at, &b.id)));
    let mut seen: HashSet<String> = HashSet::new();
    for e in ordered {
        let mut issues = Vec::new();
        let input = e.input.trim();
        let expected = e.expected_output.trim();
        if input.is_empty() || expected.is_empty() {
            issues.push(Issue::Empty);
        } else if input.chars().count() < MIN_INPUT_CHARS {
            issues.push(Issue::TooShort);
        }
        if !input.is_empty() && !seen.insert(normalise(input)) {
            issues.push(Issue::Duplicate);
        }
        if (expected.starts_with('{') || expected.starts_with('['))
            && serde_json::from_str::<serde_json::Value>(expected).is_err()
        {
            issues.push(Issue::InvalidJson);
        }
        if !issues.is_empty() {
            out.insert(e.id.clone(), issues);
        }
    }
    out
}

/// Ready for a dataset: reviewed, not excluded, no issues.
pub fn is_ready(e: &ExampleRow, issues: &HashMap<String, Vec<Issue>>) -> bool {
    e.reviewed && !e.excluded && !issues.contains_key(&e.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ex;

    #[test]
    fn flags_each_kind_of_issue() {
        let mut a = ex("a", "Rechnung 2024-118", r#"{"total": 1240}"#);
        a.created_at = "2026-11-29T10:00:00Z".into();
        let mut b = ex("b", "  rechnung   2024-118 ", r#"{"total": 1240.0}"#);
        b.created_at = "2026-11-29T10:00:01Z".into();
        let c = ex("c", "ok", "yes");
        let d = ex("d", "Netto 1.042,02 EUR", "{\"net\": 1042.02");
        let e = ex("e", "Gesamt", " ");
        let issues = check(&[a.clone(), b, c, d, e]);
        assert!(
            !issues.contains_key("a"),
            "the first of two duplicates is kept"
        );
        assert_eq!(issues["b"], vec![Issue::Duplicate]);
        assert_eq!(issues["c"], vec![Issue::TooShort]);
        assert_eq!(issues["d"], vec![Issue::InvalidJson]);
        assert_eq!(issues["e"], vec![Issue::Empty]);
        assert!(is_ready(&a, &issues));
    }

    #[test]
    fn excluded_examples_are_not_checked_and_do_not_shadow() {
        let mut a = ex("a", "Rechnung 7", "x");
        a.excluded = true;
        a.created_at = "2026-11-29T10:00:00Z".into();
        let mut b = ex("b", "Rechnung 7", "x");
        b.created_at = "2026-11-29T10:00:01Z".into();
        let issues = check(&[a.clone(), b.clone()]);
        assert!(issues.is_empty());
        assert!(!is_ready(&a, &issues));
        assert!(is_ready(&b, &issues));
    }

    #[test]
    fn unreviewed_is_not_ready() {
        let mut a = ex("a", "Rechnung 8", "x");
        a.reviewed = false;
        assert!(!is_ready(&a, &check(std::slice::from_ref(&a))));
    }
}
