//! `outbox`: every file under `testsets/` that would leave, as it would leave.

use std::path::Path;

use cledion_redact::{find_personal, find_secrets, Kind as Found};
use serde_json::{json, Value};

use crate::commands::Audit;
use crate::failure::{cannot_read, Outcome};
use crate::folder::{size_and_sha256, walk, Kind};
use crate::Done;

const SAMPLES_PER_SET: usize = 3;
const SAMPLE_CHARS: usize = 240;

fn cut_short(text: &str) -> String {
    let mut out: String = text.chars().take(SAMPLE_CHARS).collect();
    if text.chars().count() > SAMPLE_CHARS {
        out.push_str(" [...]");
    }
    out
}

/// The first, middle and last case of a cases file, as they are in it.
fn samples(file: &str, text: &str) -> Vec<Value> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut picks = vec![0, lines.len() / 2, lines.len().saturating_sub(1)];
    picks.dedup();
    picks
        .into_iter()
        .take(SAMPLES_PER_SET)
        .filter_map(|i| {
            let line = lines.get(i)?;
            let id = serde_json::from_str::<Value>(line).ok()?["id"]
                .as_str()
                .map(str::to_string);
            let (_, input, reference) = cledion_datasets::testset::preview_parts(line)?;
            Some(json!({
                "file": file,
                "case_id": id,
                "input": cut_short(&input),
                "reference": cut_short(&reference),
            }))
        })
        .collect()
}

/// What a strict redaction pass still finds in `text`: secrets, email addresses, phone numbers.
fn found(text: &str) -> (usize, usize, usize) {
    let personal = find_personal(text);
    let count = |kind: Found| personal.iter().filter(|s| s.kind == kind).count();
    (
        find_secrets(text).len(),
        count(Found::Email),
        count(Found::Phone),
    )
}

/// Why an entry under `testsets/` is not a file that leaves, if it is not.
pub(crate) fn flag(rel_in_testsets: &Path, kind: Kind) -> Option<&'static str> {
    let hidden = rel_in_testsets
        .components()
        .any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
    match kind {
        Kind::Link => Some("link: never followed, and not part of a set"),
        _ if hidden => Some("left by an export that stopped part way: not part of a set"),
        Kind::Other => Some("not a regular file"),
        Kind::File | Kind::Dir => None,
    }
}

pub fn run(audit: &Audit) -> Outcome<Done> {
    let folder = &audit.folder;
    let root = folder.path("testsets");
    let mut files = Vec::new();
    let mut flagged = Vec::new();
    let mut all_samples = Vec::new();
    let mut total = 0u64;
    let mut lines = Vec::new();
    let mut warnings = Vec::new();
    for (path, kind) in walk(&root).map_err(cannot_read("a test set folder"))? {
        let rel = folder.rel(&path);
        let inner = path.strip_prefix(&root).unwrap_or(&path);
        if let Some(why) = flag(inner, kind) {
            if path == root || !flagged_under(&flagged, &rel) {
                lines.push(format!("{rel}: {why}"));
                flagged.push(json!({"path": rel, "why": why}));
            }
            continue;
        }
        if kind != Kind::File {
            continue;
        }
        let (bytes, sha256) = size_and_sha256(&path).map_err(cannot_read("a test set file"))?;
        total += bytes;
        let mut entry = json!({"path": rel, "bytes": bytes, "sha256": sha256});
        if path.file_name().is_some_and(|n| n == "cases.jsonl") {
            let text = std::fs::read_to_string(&path).map_err(cannot_read("a cases file"))?;
            let cases = text.lines().filter(|l| !l.trim().is_empty()).count();
            let (secrets, emails, phones) = found(&text);
            entry["cases"] = json!(cases);
            entry["found"] = json!({"secrets": secrets, "emails": emails, "phones": phones});
            lines.push(format!(
                "{rel}  {bytes} bytes  {cases} cases  sha256 {sha256}"
            ));
            if secrets + emails + phones > 0 {
                warnings.push(format!(
                    "{rel}: a strict redaction pass still finds {secrets} secrets, {emails} email \
                     addresses and {phones} phone numbers in it"
                ));
            }
            all_samples.extend(samples(&rel, &text));
        } else {
            lines.push(format!("{rel}  {bytes} bytes  sha256 {sha256}"));
        }
        files.push(entry);
    }
    if files.is_empty() {
        lines.push("nothing would leave: no test set is frozen yet".to_string());
    } else {
        lines.push(format!("{} files, {total} bytes would leave", files.len()));
        for s in &all_samples {
            lines.push(format!(
                "sample {} ({}): {}",
                s["case_id"].as_str().unwrap_or("-"),
                s["file"].as_str().unwrap_or("-"),
                s["input"].as_str().unwrap_or("")
            ));
        }
    }
    lines.extend(warnings.iter().map(|w| format!("warning: {w}")));
    Ok(Done {
        result: json!({
            "files": files,
            "total_bytes": total,
            "samples": all_samples,
            "flagged": flagged,
            "warnings": warnings,
        }),
        lines,
    })
}

/// Whether `rel` sits under an entry already flagged (a leftover folder is named once).
fn flagged_under(flagged: &[Value], rel: &str) -> bool {
    flagged.iter().any(|f| {
        f["path"]
            .as_str()
            .is_some_and(|p| rel.starts_with(&format!("{p}/")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sample_is_shown_as_it_leaves_and_cut_short() {
        let long = format!("mail jane@example.com {}", "word ".repeat(100));
        let s = cut_short(&long);
        assert!(s.contains("jane@example.com"));
        assert!(s.ends_with("[...]"));
    }

    #[test]
    fn a_strict_pass_counts_what_would_leave_in_clear() {
        let (secrets, emails, phones) = found("write to jane@example.com or call +49 151 23456789");
        assert_eq!((secrets, emails, phones), (0, 1, 1));
    }

    #[test]
    fn links_and_leftovers_are_flagged_not_listed() {
        assert!(flag(
            Path::new("p/.p-test-set-v1.01J.staging/cases.jsonl"),
            Kind::File
        )
        .is_some());
        assert!(flag(Path::new("p/p-test-set-v1"), Kind::Link).is_some());
        assert!(flag(Path::new("p/p-test-set-v1/cases.jsonl"), Kind::File).is_none());
    }
}
