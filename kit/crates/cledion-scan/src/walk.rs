//! Walks a repository without following a link, and sorts its files: scanned, counted as another
//! language, or left out by reason.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::model::Counts;

/// No file over 2 MiB is read.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Folders never walked, whatever `--include-tests` says.
const LEFT_OUT: [&str; 9] = [
    "node_modules",
    ".venv",
    "venv",
    "site-packages",
    "dist",
    "build",
    ".git",
    "vendor",
    "third_party",
];
/// Test folders, left out unless `--include-tests`.
const TEST_FOLDERS: [&str; 3] = ["test", "tests", "__tests__"];

/// Source languages the scan counts but does not read, by extension.
const OTHER_SOURCES: [&str; 26] = [
    "go", "java", "kt", "kts", "rb", "php", "cs", "rs", "swift", "scala", "c", "cc", "cpp", "h",
    "hpp", "m", "mm", "dart", "ex", "exs", "clj", "lua", "r", "jl", "ipynb", "vue",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lang {
    Python,
    JavaScript,
    TypeScript,
    /// `.tsx`: TypeScript with JSX.
    Tsx,
}

impl Lang {
    pub fn of(name: &str) -> Option<Lang> {
        let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
        match ext.as_str() {
            "py" => Some(Lang::Python),
            "js" | "mjs" | "cjs" | "jsx" => Some(Lang::JavaScript),
            "ts" | "mts" | "cts" => Some(Lang::TypeScript),
            "tsx" => Some(Lang::Tsx),
            _ => None,
        }
    }

    /// The name the counts use.
    pub fn counted_as(self) -> &'static str {
        match self {
            Lang::Python => "python",
            Lang::JavaScript => "javascript",
            Lang::TypeScript | Lang::Tsx => "typescript",
        }
    }

    pub fn is_python(self) -> bool {
        self == Lang::Python
    }
}

/// A file to scan.
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Relative to the root, with `/`.
    pub rel: String,
    pub abs: PathBuf,
    pub lang: Lang,
}

/// What the walk found.
#[derive(Debug, Default)]
pub struct Walked {
    pub files: Vec<SourceFile>,
    /// `package.json` files, relative, for the tracer step.
    pub package_jsons: Vec<String>,
    pub counts: Counts,
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

/// A test file by its name: `test_*.py`, `*_test.py`, `*.test.*`, `*.spec.*`.
pub fn is_test_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("test_") && lower.ends_with(".py"))
        || lower.ends_with("_test.py")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}

/// A file the scan never reads, by its name: `.env` files, keys and certificates.
pub fn never_read(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
        Some("env_file")
    } else if lower.ends_with(".pem") || lower.ends_with(".key") {
        Some("key_file")
    } else {
        None
    }
}

/// Walks `root`, never through a link; folders and files in a sorted order.
pub fn walk(root: &Path, include_tests: bool) -> std::io::Result<Walked> {
    let mut out = Walked::default();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = match std::fs::read_dir(&dir) {
            Ok(rd) => rd.filter_map(Result::ok).collect(),
            Err(e) if dir == root => return Err(e),
            Err(_) => {
                bump(&mut out.counts.left_out_folders, "unreadable");
                continue;
            }
        };
        entries.sort_by_key(|e| e.file_name());
        let mut subdirs = Vec::new();
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let Ok(kind) = entry.file_type() else {
                bump(&mut out.counts.left_out_files, "unreadable");
                continue;
            };
            if kind.is_symlink() {
                bump(&mut out.counts.left_out_files, "link");
                continue;
            }
            if kind.is_dir() {
                if LEFT_OUT.contains(&name.as_str())
                    || (!include_tests && TEST_FOLDERS.contains(&name.as_str()))
                {
                    bump(&mut out.counts.left_out_folders, &name);
                } else {
                    subdirs.push((entry.path(), child_rel));
                }
                continue;
            }
            if !kind.is_file() {
                bump(&mut out.counts.left_out_files, "not_a_file");
                continue;
            }
            if let Some(reason) = never_read(&name) {
                bump(&mut out.counts.left_out_files, reason);
                continue;
            }
            if name == "package.json" {
                out.package_jsons.push(child_rel.clone());
            }
            let Some(lang) = Lang::of(&name) else {
                if let Some((_, ext)) = name.rsplit_once('.') {
                    let ext = ext.to_ascii_lowercase();
                    if OTHER_SOURCES.contains(&ext.as_str()) {
                        bump(&mut out.counts.not_scanned, &format!(".{ext}"));
                    }
                }
                continue;
            };
            if !include_tests && is_test_file(&name) {
                bump(&mut out.counts.left_out_files, "test");
                continue;
            }
            match entry.metadata() {
                Ok(m) if m.len() > MAX_FILE_BYTES => {
                    bump(&mut out.counts.left_out_files, "too_large");
                    continue;
                }
                Ok(_) => {}
                Err(_) => {
                    bump(&mut out.counts.left_out_files, "unreadable");
                    continue;
                }
            }
            out.files.push(SourceFile {
                rel: child_rel,
                abs: entry.path(),
                lang,
            });
        }
        // Popped in reverse, so the first folder is walked first.
        for d in subdirs.into_iter().rev() {
            stack.push(d);
        }
    }
    out.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    out.package_jsons.sort();
    Ok(out)
}

/// The file's text: `None` when it cannot be read, is a link by now, is over the cap, or is
/// binary (a NUL byte in its first 8 KiB). Invalid UTF-8 is replaced.
pub fn read_text(path: &Path) -> Result<String, &'static str> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    if meta.file_type().is_symlink() {
        return Err("link");
    }
    if !meta.is_file() {
        return Err("not_a_file");
    }
    text_of(std::fs::File::open(path).map_err(|_| "unreadable")?)
}

/// The text of a file already opened, by the rules of [`read_text`].
pub fn text_of(file: std::fs::File) -> Result<String, &'static str> {
    use std::io::Read as _;
    if !file.metadata().map_err(|_| "unreadable")?.is_file() {
        return Err("not_a_file");
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "unreadable")?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("too_large");
    }
    if bytes[..bytes.len().min(8192)].contains(&0) {
        return Err("binary");
    }
    Ok(match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_files_and_secret_files_are_known_by_name() {
        for t in [
            "test_a.py",
            "a_test.py",
            "a.test.ts",
            "b.spec.js",
            "Button.test.tsx",
        ] {
            assert!(is_test_file(t), "{t}");
        }
        for not in ["latest.py", "contest.ts", "testing.py", "spec.ts"] {
            assert!(!is_test_file(not), "{not}");
        }
        assert_eq!(never_read(".env"), Some("env_file"));
        assert_eq!(never_read(".env.local"), Some("env_file"));
        assert_eq!(never_read("prod.env"), Some("env_file"));
        assert_eq!(never_read("server.pem"), Some("key_file"));
        assert_eq!(never_read("id.key"), Some("key_file"));
        assert_eq!(never_read("keys.py"), None);
    }

    #[test]
    fn languages_by_extension() {
        assert_eq!(Lang::of("a.py"), Some(Lang::Python));
        assert_eq!(Lang::of("a.mjs"), Some(Lang::JavaScript));
        assert_eq!(Lang::of("a.jsx"), Some(Lang::JavaScript));
        assert_eq!(Lang::of("a.ts"), Some(Lang::TypeScript));
        assert_eq!(Lang::of("a.tsx"), Some(Lang::Tsx));
        assert_eq!(Lang::of("a.go"), None);
        assert_eq!(Lang::of("Makefile"), None);
    }
}
