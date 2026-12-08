//! A dataset version on disk: `train.jsonl`, `held_out.jsonl` and `manifest.json`.
//!
//! Each line is one example in the chat format most fine-tuning tools read:
//! `{"id":…,"messages":[{"role":"user","content":input},{"role":"assistant","content":expected}]}`.
//! Lines are ordered by digest, the manifest records every file's sha256, and the manifest text
//! is stored with the version, so exporting the same version again writes the same bytes.

use cledion_db::types::{ExampleRow, Split, SplitRule};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MANIFEST_KIND: &str = "cledion.dataset_manifest";
pub const FORMAT: &str = "chat_messages_jsonl";
pub const TRAIN_FILE: &str = "train.jsonl";
pub const HELD_OUT_FILE: &str = "held_out.jsonl";
pub const MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: String,
    pub kind: String,
    pub dataset_id: String,
    pub dataset_version_id: String,
    pub task_id: String,
    pub task_title: String,
    pub version: u32,
    /// ISO-8601 UTC.
    pub created_at: String,
    pub split_rule: SplitRule,
    /// The seed of the split hash (the dataset id).
    pub seed: String,
    pub format: String,
    /// A unique string to search a model's training data or outputs for, to tell whether this
    /// dataset (and so its held-out set) leaked into it.
    pub canary: String,
    pub counts: Counts,
    pub files: Vec<FileEntry>,
    pub examples: SplitIds,
    pub contents: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub train: u32,
    pub held_out: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub name: String,
    pub sha256: String,
    pub lines: u32,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SplitIds {
    pub train: Vec<String>,
    pub held_out: Vec<String>,
}

#[derive(Serialize)]
struct Line<'a> {
    id: &'a str,
    messages: [Message<'a>; 2],
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ExportError {
    #[error("no example is ready for a dataset")]
    Empty,
    #[error("an example of this version is gone")]
    MissingExample,
    #[error("the files no longer match the version's manifest")]
    Changed,
    #[error("the manifest cannot be read")]
    BadManifest,
}

impl ExportError {
    pub fn code(&self) -> &'static str {
        match self {
            ExportError::Empty => "DATASET_EMPTY",
            ExportError::MissingExample => "DATASET_EXAMPLE_GONE",
            ExportError::Changed => "DATASET_CHANGED",
            ExportError::BadManifest => "DATASET_BAD_MANIFEST",
        }
    }
}

/// What a version is cut from.
pub struct VersionInput<'a> {
    pub dataset_id: &'a str,
    pub dataset_version_id: &'a str,
    pub task_id: &'a str,
    pub task_title: &'a str,
    pub version: u32,
    pub created_at: &'a str,
    pub split_rule: SplitRule,
    /// Ready examples with their split.
    pub examples: Vec<(&'a ExampleRow, Split)>,
}

fn jsonl(rows: &[&ExampleRow]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in rows {
        let line = Line {
            id: &e.id,
            messages: [
                Message {
                    role: "user",
                    content: &e.input,
                },
                Message {
                    role: "assistant",
                    content: &e.expected_output,
                },
            ],
        };
        // Serialising plain strings cannot fail.
        out.extend(serde_json::to_vec(&line).unwrap_or_default());
        out.push(b'\n');
    }
    out
}

fn sorted(mut rows: Vec<&ExampleRow>) -> Vec<&ExampleRow> {
    rows.sort_by(|a, b| (&a.sha256, &a.id).cmp(&(&b.sha256, &b.id)));
    rows
}

/// The two JSONL files, in manifest order.
pub fn render(train: Vec<&ExampleRow>, held_out: Vec<&ExampleRow>) -> Vec<(String, Vec<u8>)> {
    vec![
        (TRAIN_FILE.to_string(), jsonl(&sorted(train))),
        (HELD_OUT_FILE.to_string(), jsonl(&sorted(held_out))),
    ]
}

/// The manifest of a new version. Fails when no example is given.
pub fn manifest(input: VersionInput<'_>) -> Result<Manifest, ExportError> {
    if input.examples.is_empty() {
        return Err(ExportError::Empty);
    }
    let train: Vec<&ExampleRow> = input
        .examples
        .iter()
        .filter(|(_, s)| *s == Split::Train)
        .map(|(e, _)| *e)
        .collect();
    let held: Vec<&ExampleRow> = input
        .examples
        .iter()
        .filter(|(_, s)| *s == Split::HeldOut)
        .map(|(e, _)| *e)
        .collect();
    let train = sorted(train);
    let held = sorted(held);
    let files = render(train.clone(), held.clone())
        .into_iter()
        .map(|(name, bytes)| FileEntry {
            sha256: crate::sha_hex(&bytes),
            lines: bytes.iter().filter(|b| **b == b'\n').count() as u32,
            bytes: bytes.len() as u64,
            name,
        })
        .collect();
    let canary = format!(
        "CLEDION-CANARY-{}",
        &crate::sha_hex(format!("{}:{}", input.dataset_id, input.version).as_bytes())[..24]
    );
    Ok(Manifest {
        schema_version: "0.1.0".into(),
        kind: MANIFEST_KIND.into(),
        dataset_id: input.dataset_id.into(),
        dataset_version_id: input.dataset_version_id.into(),
        task_id: input.task_id.into(),
        task_title: input.task_title.into(),
        version: input.version,
        created_at: input.created_at.into(),
        split_rule: input.split_rule,
        seed: input.dataset_id.into(),
        format: FORMAT.into(),
        canary,
        counts: Counts {
            train: train.len() as u32,
            held_out: held.len() as u32,
        },
        files,
        examples: SplitIds {
            train: train.iter().map(|e| e.id.clone()).collect(),
            held_out: held.iter().map(|e| e.id.clone()).collect(),
        },
        contents: "Redacted text only: no audio, no screenshots, no documents.".into(),
    })
}

/// The manifest as stored and written: pretty JSON with a final newline.
pub fn manifest_text(m: &Manifest) -> String {
    let mut s = serde_json::to_string_pretty(m).unwrap_or_default();
    s.push('\n');
    s
}

/// Every file of a stored version, checked against its manifest: the JSONL files rendered
/// from the examples it names, then `manifest.json` exactly as stored.
pub fn files_for(
    manifest_text: &str,
    lookup: impl Fn(&str) -> Option<ExampleRow>,
) -> Result<Vec<(String, Vec<u8>)>, ExportError> {
    let m: Manifest = serde_json::from_str(manifest_text).map_err(|_| ExportError::BadManifest)?;
    let fetch = |ids: &[String]| -> Result<Vec<ExampleRow>, ExportError> {
        ids.iter()
            .map(|id| lookup(id).ok_or(ExportError::MissingExample))
            .collect()
    };
    let train = fetch(&m.examples.train)?;
    let held = fetch(&m.examples.held_out)?;
    let files = render(train.iter().collect(), held.iter().collect());
    for (name, bytes) in &files {
        let entry = m.files.iter().find(|f| &f.name == name);
        if entry.map(|f| f.sha256.as_str()) != Some(crate::sha_hex(bytes).as_str()) {
            return Err(ExportError::Changed);
        }
    }
    let mut out = files;
    out.push((MANIFEST_FILE.to_string(), manifest_text.as_bytes().to_vec()));
    Ok(out)
}

/// A folder name from a task title: lowercase ASCII words joined by `-`, then `-v<N>`.
pub fn folder_name(task_title: &str, version: u32) -> String {
    let mut slug = String::new();
    for c in task_title.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_end_matches('-');
    let slug = if slug.is_empty() { "dataset" } else { slug };
    let slug: String = slug.chars().take(48).collect();
    format!("{}-v{version}", slug.trim_end_matches('-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::ex;

    fn build(rows: &[ExampleRow]) -> (Manifest, String) {
        let examples = rows
            .iter()
            .enumerate()
            .map(|(i, e)| {
                (
                    e,
                    if i % 4 == 0 {
                        Split::HeldOut
                    } else {
                        Split::Train
                    },
                )
            })
            .collect();
        let m = manifest(VersionInput {
            dataset_id: "ds_1",
            dataset_version_id: "dv_1",
            task_id: "task_1",
            task_title: "Invoice intake",
            version: 1,
            created_at: "2026-11-29T10:00:00Z",
            split_rule: SplitRule::P80,
            examples,
        })
        .unwrap();
        let text = manifest_text(&m);
        (m, text)
    }

    fn rows() -> Vec<ExampleRow> {
        vec![
            ex(
                "ex_a",
                "Rechnung 2024-118 · Exampla Metallbau",
                r#"{"supplier":"Exampla Metallbau"}"#,
            ),
            ex("ex_b", "Gesamt 1.240,00 EUR", r#"{"total":1240.0}"#),
            ex("ex_c", "Netto 1.042,02 EUR", r#"{"net":1042.02}"#),
            ex(
                "ex_d",
                "Rechnung_2024-118.pdf",
                r#"{"folder":"2024/Q4/Exampla"}"#,
            ),
            ex("ex_e", "Line with \"quotes\"\nand a newline", "ok"),
        ]
    }

    #[test]
    fn re_export_is_byte_identical() {
        let rows = rows();
        let (m, text) = build(&rows);
        assert_eq!(m.counts.train + m.counts.held_out, 5);
        let look = |id: &str| rows.iter().find(|e| e.id == id).cloned();
        let a = files_for(&text, look).unwrap();
        let b = files_for(&text, look).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.last().unwrap().1, text.as_bytes());
    }

    #[test]
    fn lines_are_chat_messages_one_per_example() {
        let rows = rows();
        let (_, text) = build(&rows);
        let files = files_for(&text, |id| rows.iter().find(|e| e.id == id).cloned()).unwrap();
        let train = String::from_utf8(files[0].1.clone()).unwrap();
        for line in train.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["messages"][0]["role"], "user");
            assert_eq!(v["messages"][1]["role"], "assistant");
        }
        assert_eq!(
            train.lines().count() + files[1].1.iter().filter(|b| **b == b'\n').count(),
            5
        );
    }

    #[test]
    fn a_changed_example_is_refused() {
        let rows = rows();
        let (_, text) = build(&rows);
        let err = files_for(&text, |id| {
            rows.iter().find(|e| e.id == id).cloned().map(|mut e| {
                e.expected_output.push('!');
                e
            })
        })
        .unwrap_err();
        assert_eq!(err, ExportError::Changed);
        let gone = files_for(&text, |_| None).unwrap_err();
        assert_eq!(gone, ExportError::MissingExample);
    }

    #[test]
    fn empty_versions_are_refused() {
        let err = manifest(VersionInput {
            dataset_id: "ds_1",
            dataset_version_id: "dv_1",
            task_id: "t",
            task_title: "t",
            version: 1,
            created_at: "x",
            split_rule: SplitRule::P80,
            examples: vec![],
        })
        .unwrap_err();
        assert_eq!(err, ExportError::Empty);
    }

    #[test]
    fn folder_names_are_plain() {
        assert_eq!(folder_name("Invoice intake", 3), "invoice-intake-v3");
        assert_eq!(
            folder_name("Rechnungsprüfung / Ablage!", 1),
            "rechnungspr-fung-ablage-v1"
        );
        assert_eq!(folder_name("…", 2), "dataset-v2");
    }
}
