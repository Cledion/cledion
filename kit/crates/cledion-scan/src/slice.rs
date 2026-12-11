//! The code a model reads about one process: its function, the prompt, the schema, the callers'
//! call lines and the lines that use the answer. Capped, masked, and kept in memory only.

use std::collections::HashMap;
use std::path::{Component, Path};

use cledion_engine::held::{HeldDir, Kind, Refused};
use cledion_redact::PrivacyLevel;

use crate::walk::{never_read, text_of};

/// The cap on a slice, in `cledion-llm`'s approximate tokens.
pub const CAP_TOKENS: u32 = 12_000;

/// A range of lines of one file, and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    pub path: String,
    pub from: u32,
    pub to: u32,
    pub what: &'static str,
}

/// The text, masked, and what was cut to keep it under the cap.
#[derive(Debug, Clone, Default)]
pub struct Slice {
    pub text: String,
    pub cut: Vec<String>,
    pub tokens: u32,
    /// The files the text holds lines of, each with its size in bytes, in the order read.
    pub files: Vec<(String, u64)>,
    /// The lines the text holds: path, first and last line.
    pub shown: Vec<(String, u32, u32)>,
    /// Files a piece names that were refused, each with its reason (`link`, `too_large`...).
    pub skipped: Vec<String>,
}

/// A path the code names, kept only when it stays inside the repository.
pub fn inside(rel: &str) -> bool {
    let p = Path::new(rel);
    !rel.is_empty()
        && p.components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

/// The text of `rel` and its size, opened through folders held from the repository's root, so a
/// link at any step is refused, never followed. `missing` when nothing is there.
pub fn read_held(root: &HeldDir, rel: &str) -> Result<(String, u64), &'static str> {
    if !inside(rel) {
        return Err("outside");
    }
    let parts: Vec<&str> = rel
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let Some((name, dirs)) = parts.split_last() else {
        return Err("missing");
    };
    let mut below: Option<HeldDir> = None;
    for dir in dirs {
        let at = below.as_ref().unwrap_or(root);
        below = Some(match at.child(dir) {
            Ok(held) => held,
            Err(Refused::Link(_)) => return Err("link"),
            Err(Refused::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err("missing")
            }
            Err(Refused::Io(_)) => return Err("unreadable"),
        });
    }
    let at = below.as_ref().unwrap_or(root);
    match at.entry(name) {
        Ok(None) => return Err("missing"),
        Ok(Some(e)) if e.kind == Kind::Link => return Err("link"),
        Ok(Some(e)) if e.kind != Kind::File => return Err("not_a_file"),
        Ok(Some(_)) => {}
        Err(_) => return Err("unreadable"),
    }
    let file = at.open_read(name).map_err(|_| "unreadable")?;
    let size = file.metadata().map_err(|_| "unreadable")?.len();
    Ok((text_of(file)?, size))
}

/// A piece's lines, masked: a prompt, in a file or written in code, as text; code as code, where
/// a key-like name followed by a name the code refers to (`api_key=key`) holds no secret and
/// stays as written.
fn mask(body: &str, what: &str, level: PrivacyLevel) -> String {
    if what == "prompt file" || what == "prompt" {
        cledion_redact::redact_text(body, level).text
    } else {
        cledion_redact::redact_code(body, level).text
    }
}

/// Builds the slice from pieces in the order given: the first fill the cap first.
pub fn build(root: &Path, pieces: &[Piece], level: PrivacyLevel, cap: u32) -> Slice {
    let held = HeldDir::open_as_named(root).ok();
    let mut files: HashMap<&str, Option<Vec<String>>> = HashMap::new();
    let mut sizes: HashMap<String, u64> = HashMap::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut read_files: Vec<(String, u64)> = Vec::new();
    let mut shown: Vec<(String, u32, u32)> = Vec::new();
    let mut taken: Vec<&Piece> = Vec::new();
    let mut out = String::new();
    let mut cut = Vec::new();
    let mut used = 0u32;
    for piece in pieces {
        if taken
            .iter()
            .any(|t| t.path == piece.path && t.from <= piece.from && piece.to <= t.to)
        {
            continue;
        }
        let lines = files.entry(piece.path.as_str()).or_insert_with(|| {
            let name = piece.path.rsplit('/').next().unwrap_or(&piece.path);
            let read = match (&held, never_read(name)) {
                (_, Some(reason)) => Err(reason),
                (None, None) => Err("unreadable"),
                (Some(held), None) => read_held(held, &piece.path),
            };
            match read {
                Ok((text, size)) => {
                    sizes.insert(piece.path.clone(), size);
                    Some(text.lines().map(str::to_string).collect())
                }
                Err("missing") => None,
                Err(reason) => {
                    skipped.push(format!("{}: {} skipped ({reason})", piece.what, piece.path));
                    None
                }
            }
        });
        let Some(lines) = lines else {
            continue;
        };
        let from = piece.from.max(1);
        let to = piece.to.min(lines.len() as u32);
        if from > to {
            continue;
        }
        let header = format!(
            "--- {} lines {}-{} ({}) ---\n",
            piece.path, from, to, piece.what
        );
        let mut body = String::new();
        let mut last = from - 1;
        for n in from..=to {
            let l = &lines[(n - 1) as usize];
            let next = cledion_llm::approx_tokens(&header)
                + cledion_llm::approx_tokens(&body)
                + cledion_llm::approx_tokens(l)
                + 1;
            if used + next > cap {
                break;
            }
            body.push_str(l);
            body.push('\n');
            last = n;
        }
        if last < to {
            let what = format!("{}: {} lines {}-{}", piece.what, piece.path, last + 1, to);
            cut.push(what);
        }
        if last >= from {
            let head = if last < to {
                format!(
                    "--- {} lines {}-{} ({}) ---\n",
                    piece.path, from, last, piece.what
                )
            } else {
                header
            };
            used += cledion_llm::approx_tokens(&head) + cledion_llm::approx_tokens(&body);
            out.push_str(&cledion_redact::redact_text(&head, level).text);
            out.push_str(&mask(&body, piece.what, level));
            taken.push(piece);
            shown.push((piece.path.clone(), from, last));
            if !read_files.iter().any(|(p, _)| *p == piece.path) {
                let size = sizes.get(&piece.path).copied().unwrap_or(0);
                read_files.push((piece.path.clone(), size));
            }
        }
    }
    let tokens = cledion_llm::approx_tokens(&out);
    Slice {
        text: out,
        cut,
        tokens,
        files: read_files,
        shown,
        skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece(path: &str, from: u32, to: u32, what: &'static str) -> Piece {
        Piece {
            path: path.into(),
            from,
            to,
            what,
        }
    }

    #[test]
    fn paths_outside_the_repository_are_refused() {
        assert!(inside("src/a.py"));
        assert!(!inside("../a.py"));
        assert!(!inside("/etc/passwd"));
        assert!(!inside(""));
    }

    #[test]
    fn the_cap_cuts_and_says_what_was_cut() {
        let dir = tempfile::tempdir().unwrap();
        let body: String = (0..400)
            .map(|i| format!("line number {i} of the function\n"))
            .collect();
        std::fs::write(dir.path().join("a.py"), &body).unwrap();
        let s = build(
            dir.path(),
            &[
                piece("a.py", 1, 400, "function"),
                piece("a.py", 5, 9, "caller"),
            ],
            PrivacyLevel::Standard,
            500,
        );
        assert!(s.tokens <= 520, "{}", s.tokens);
        assert_eq!(s.cut.len(), 1);
        assert!(s.cut[0].starts_with("function: a.py lines "));
    }

    #[test]
    fn env_files_and_secrets_never_reach_the_slice() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "TOKEN=abc\n").unwrap();
        let key = format!("sk-{}", "Q".repeat(40));
        std::fs::write(dir.path().join("a.py"), format!("key = \"{key}\"\n")).unwrap();
        let s = build(
            dir.path(),
            &[
                piece(".env", 1, 1, "prompt"),
                piece("a.py", 1, 1, "function"),
            ],
            PrivacyLevel::Standard,
            CAP_TOKENS,
        );
        assert!(!s.text.contains("TOKEN=abc"));
        assert!(!s.text.contains(&key));
        assert!(s.text.contains("a.py lines 1-1"));
    }
}
