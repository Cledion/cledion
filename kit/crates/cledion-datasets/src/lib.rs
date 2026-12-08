//! Datasets: turn a task's examples into a versioned training set and a held-out set.
//!
//! Pure logic, no I/O: [`hygiene`] flags examples that should not be trained on, [`split`]
//! assigns train / held-out with a seeded hash (stable as examples are added), [`export`]
//! renders the JSONL files and the manifest byte for byte the same every time, and [`import`]
//! reads JSONL or CSV examples (redacted before they are stored).

pub mod answers;
pub mod export;
pub mod hygiene;
pub mod import;
pub mod split;
pub mod testset;

use sha2::{Digest, Sha256};

/// Hex sha256 of an example's input and expected output (the same digest the structurer
/// writes, so an imported duplicate of a captured example is recognised).
pub fn example_sha(input: &str, expected_output: &str) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    h.update(b"\0");
    h.update(expected_output.as_bytes());
    hex::encode(h.finalize())
}

pub(crate) fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
pub(crate) mod testing {
    use cledion_db::types::ExampleRow;

    pub fn ex(id: &str, input: &str, expected: &str) -> ExampleRow {
        ExampleRow {
            id: id.into(),
            task_id: "task_1".into(),
            session_id: None,
            step_id: None,
            input: input.into(),
            expected_output: expected.into(),
            origin: "manual".into(),
            reviewed: true,
            split: None,
            excluded: false,
            sha256: crate::example_sha(input, expected),
            created_at: format!("2026-11-29T10:00:{:0>2}Z", id.len() % 60),
        }
    }
}
