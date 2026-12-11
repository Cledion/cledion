//! Walks a repository without following a link, and sorts its files: scanned, counted as another
//! language, or left out by reason.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::model::Counts;

/// No file over 2 MiB is read.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Folders never walked, whatever `--include-tests` says.
const LEFT_OUT: [&str; 7] = [
    "node_modules",
    ".venv",
    "venv",
    "site-packages",
    ".git",
    "vendor",
    "third_party",
];
/// Folders of build output, left out only when a `.gitignore` lists them: an app may name its
/// own package `build`.
const BUILD_FOLDERS: [&str; 2] = ["build", "dist"];
/// A `.gitignore` longer than this is not read.
const MAX_GITIGNORE_BYTES: u64 = 64 * 1024;
/// Test folders, left out unless `--include-tests`: end-to-end tests' too.
const TEST_FOLDERS: [&str; 4] = ["test", "tests", "__tests__", "e2e"];

/// Source languages the scan counts but does not read, by extension.
const OTHER_SOURCES: [&str; 26] = [
    "go", "java", "kt", "kts", "rb", "php", "cs", "rs", "swift", "scala", "c", "cc", "cpp", "h",
    "hpp", "m", "mm", "dart", "ex", "exs", "clj", "lua", "r", "jl", "ipynb", "vue",
];

/// The language of an extension `counts.not_scanned` holds (`.go`), for a person to read.
pub fn language_named(ext: &str) -> &'static str {
    match ext.trim_start_matches('.') {
        "go" => "Go",
        "java" => "Java",
        "kt" | "kts" => "Kotlin",
        "rb" => "Ruby",
        "php" => "PHP",
        "cs" => "C#",
        "rs" => "Rust",
        "swift" => "Swift",
        "scala" => "Scala",
        "c" => "C",
        "cc" | "cpp" => "C++",
        "h" | "hpp" => "C or C++ header",
        "m" => "Objective-C",
        "mm" => "Objective-C++",
        "dart" => "Dart",
        "ex" | "exs" => "Elixir",
        "clj" => "Clojure",
        "lua" => "Lua",
        "r" => "R",
        "jl" => "Julia",
        "ipynb" => "Jupyter notebook",
        "vue" => "Vue",
        _ => "another language",
    }
}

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
    /// `Procfile` files, relative, for the tracer step.
    pub procfiles: Vec<String>,
    /// `pyproject.toml` files, relative, for the tracer step's console scripts.
    pub pyprojects: Vec<String>,
    pub counts: Counts,
    /// Files of a scanned language left out by name or size, with the reason: `minified`,
    /// `too_large`, `excluded`; and the folders `--exclude` left out, as `excluded`.
    pub named: Vec<(String, &'static str)>,
    /// Every file and folder the walk left out, with its reason as the counts name it: what an
    /// `--add` entry whose file was not read is told.
    pub skipped: Vec<(String, &'static str)>,
}

impl Walked {
    /// Why the walk left out `rel`: its own reason, or its folder's.
    pub fn left_out_reason(&self, rel: &str) -> Option<&'static str> {
        self.skipped.iter().find_map(|(path, reason)| {
            let under = rel
                .strip_prefix(path.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
            under.then_some(*reason)
        })
    }
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}

/// The patterns of a `.gitignore`, as written: no comments, negations or blank lines.
fn gitignore_patterns(path: &Path) -> Vec<String> {
    let small = std::fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_GITIGNORE_BYTES);
    if !small {
        return Vec::new();
    }
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .map(str::to_string)
        .collect()
}

/// Whether the folder `name` in `parent` is listed by a `.gitignore` of `parent` or of a folder
/// above it (`build`, `/build/`, `**/dist`, `web/dist/*`).
fn gitignored(ignores: &HashMap<String, Vec<String>>, parent: &str, name: &str) -> bool {
    let full = if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    };
    ignores.iter().any(|(dir, patterns)| {
        let below = if dir.is_empty() {
            Some(full.as_str())
        } else {
            full.strip_prefix(dir.as_str())
                .and_then(|r| r.strip_prefix('/'))
        };
        let Some(below) = below else {
            return false;
        };
        patterns.iter().any(|p| {
            let p = p.strip_prefix("**/").unwrap_or(p);
            let p = p
                .strip_suffix("/**")
                .or_else(|| p.strip_suffix("/*"))
                .unwrap_or(p);
            let p = p.trim_end_matches('/');
            match p.strip_prefix('/') {
                Some(anchored) => anchored == below,
                None if p.contains('/') => p == below,
                None => p == name,
            }
        })
    })
}

/// A minified or bundled file by its name: `*.min.js`, `*.bundle.js` and their kin.
pub fn minified_by_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains(".min.") || lower.contains(".bundle.") || lower.ends_with("-bundle.js")
}

/// Whether `--exclude` pattern `pattern` matches the relative path `rel` (with `/`): a pattern
/// with no `/` matches the name of the file or folder (`*.min.js`, `fixtures`), one with a `/`
/// the whole path (`web/public/**`). `*` is any run of characters but `/`, `**/` any run of
/// whole folders (none included), a `**` at the end any run, and `?` one character but `/`. Both
/// are read as characters, never bytes: `?` takes `é` whole.
pub fn excluded(pattern: &str, rel: &str) -> bool {
    let target = if pattern.contains('/') {
        rel
    } else {
        rel.rsplit('/').next().unwrap_or(rel)
    };
    let p: Vec<char> = pattern.trim_start_matches("./").chars().collect();
    let s: Vec<char> = target.chars().collect();
    glob(&p, &s)
}

/// Whether `rel` or a folder above it is matched by one of `patterns`: a file `--exclude` leaves
/// out, by itself or by its folder. `rel` is read as a reader opens it, its empty and `.` parts
/// dropped (`prompts/./system.txt` is `prompts/system.txt`).
pub fn excluded_path(patterns: &[String], rel: &str) -> bool {
    let parts: Vec<&str> = rel
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    (1..=parts.len()).any(|n| {
        let prefix = parts[..n].join("/");
        patterns.iter().any(|p| excluded(p, &prefix))
    })
}

/// A glob match, each (pattern place, text place) tried once: the time grows with the product
/// of their lengths, never combinatorially with the number of `*`.
fn glob(p: &[char], s: &[char]) -> bool {
    let mut memo = vec![None; (p.len() + 1) * (s.len() + 1)];
    glob_at(p, s, 0, 0, &mut memo)
}

fn glob_at(p: &[char], s: &[char], pi: usize, si: usize, memo: &mut [Option<bool>]) -> bool {
    let key = pi * (s.len() + 1) + si;
    if let Some(known) = memo[key] {
        return known;
    }
    let matched = match p.get(pi) {
        None => si == s.len(),
        Some('*') if p.get(pi + 1) == Some(&'*') => {
            // `**/` takes whole folders, so what follows starts a name; a bare `**`, any run.
            let folders = p.get(pi + 2) == Some(&'/');
            let next = if folders { pi + 3 } else { pi + 2 };
            let mut any = false;
            for i in si..=s.len() {
                if (!folders || i == si || s[i - 1] == '/') && glob_at(p, s, next, i, memo) {
                    any = true;
                    break;
                }
            }
            any
        }
        Some('*') => {
            let mut any = false;
            for i in si..=s.len() {
                if i > si && s[i - 1] == '/' {
                    break;
                }
                if glob_at(p, s, pi + 1, i, memo) {
                    any = true;
                    break;
                }
            }
            any
        }
        Some('?') => si < s.len() && s[si] != '/' && glob_at(p, s, pi + 1, si + 1, memo),
        Some(c) => s.get(si) == Some(c) && glob_at(p, s, pi + 1, si + 1, memo),
    };
    memo[key] = Some(matched);
    matched
}

/// A test file by its name: `test_*.py`, `*_test.py`, Django's `tests.py` and `*_tests.py`,
/// pytest's `conftest.py`, `*.test.*`, `*.spec.*`.
pub fn is_test_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("test_") && lower.ends_with(".py"))
        || lower.ends_with("_test.py")
        || lower == "tests.py"
        || lower.ends_with("_tests.py")
        || lower == "conftest.py"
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

/// Walks `root`, never through a link; folders and files in a sorted order. A file or folder an
/// `exclude` pattern matches is left out as `excluded`.
pub fn walk(root: &Path, include_tests: bool, exclude: &[String]) -> std::io::Result<Walked> {
    let mut out = Walked::default();
    // Each walked folder's `.gitignore` patterns, by the folder's relative path.
    let mut ignores: HashMap<String, Vec<String>> = HashMap::new();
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
        let patterns = gitignore_patterns(&dir.join(".gitignore"));
        if !patterns.is_empty() {
            ignores.insert(rel.clone(), patterns);
        }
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
            let is_excluded = exclude.iter().any(|p| excluded(p, &child_rel));
            if kind.is_dir() {
                let never = LEFT_OUT.iter().find(|f| **f == name).copied();
                let tests = TEST_FOLDERS
                    .iter()
                    .find(|f| !include_tests && **f == name)
                    .copied();
                // A `build` or `dist` folder is build output only when a `.gitignore` says so.
                let built = BUILD_FOLDERS
                    .iter()
                    .find(|f| **f == name && gitignored(&ignores, &rel, &name))
                    .copied();
                if is_excluded {
                    bump(&mut out.counts.left_out_folders, "excluded");
                    out.named.push((child_rel.clone(), "excluded"));
                    out.skipped.push((child_rel, "excluded"));
                } else if let Some(folder) = never.or(tests).or(built) {
                    bump(&mut out.counts.left_out_folders, folder);
                    out.skipped.push((child_rel, folder));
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
            // An excluded file is gone before anything else reads it: no manifest for the
            // tracer, no count of another language. Every one is counted as `excluded`; one of
            // a scanned language is named too.
            if is_excluded {
                bump(&mut out.counts.left_out_files, "excluded");
                if Lang::of(&name).is_some() {
                    out.named.push((child_rel.clone(), "excluded"));
                    out.skipped.push((child_rel, "excluded"));
                }
                continue;
            }
            if name == "package.json" {
                out.package_jsons.push(child_rel.clone());
            }
            if name == "Procfile" {
                out.procfiles.push(child_rel.clone());
            }
            if name == "pyproject.toml" {
                out.pyprojects.push(child_rel.clone());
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
                out.skipped.push((child_rel, "test"));
                continue;
            }
            if !lang.is_python() && minified_by_name(&name) {
                bump(&mut out.counts.left_out_files, "minified");
                out.named.push((child_rel.clone(), "minified"));
                out.skipped.push((child_rel, "minified"));
                continue;
            }
            match entry.metadata() {
                Ok(m) if m.len() > MAX_FILE_BYTES => {
                    bump(&mut out.counts.left_out_files, "too_large");
                    out.named.push((child_rel.clone(), "too_large"));
                    out.skipped.push((child_rel, "too_large"));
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
    out.procfiles.sort();
    out.pyprojects.sort();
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
    fn exclude_patterns_match_names_and_paths() {
        assert!(excluded("*.min.js", "web/public/a.min.js"));
        assert!(excluded("fixtures", "app/fixtures"));
        assert!(!excluded("fixtures", "app/fixtures2"));
        assert!(excluded("web/public/**", "web/public/x/y.js"));
        assert!(excluded("web/*/a.js", "web/public/a.js"));
        assert!(!excluded("web/*/a.js", "web/public/x/a.js"));
        assert!(excluded("**/gen/*.ts", "a/b/gen/c.ts"));
        assert!(excluded("./web/a?.js", "web/ab.js"));
        assert!(!excluded("web/a?.js", "web/a/.js"));
    }

    #[test]
    fn minified_files_by_name() {
        assert!(minified_by_name("pdf.worker.min.js"));
        assert!(minified_by_name("app.bundle.js"));
        assert!(minified_by_name("chat-bundle.js"));
        assert!(!minified_by_name("admin.js"));
        assert!(!minified_by_name("prompts.ts"));
    }

    #[test]
    fn the_reason_a_path_was_left_out_is_its_own_or_its_folders() {
        let w = Walked {
            skipped: vec![
                ("web/fixtures".into(), "excluded"),
                ("web/a.min.js".into(), "minified"),
                ("node_modules".into(), "node_modules"),
            ],
            ..Walked::default()
        };
        assert_eq!(w.left_out_reason("web/a.min.js"), Some("minified"));
        assert_eq!(w.left_out_reason("web/fixtures/x/y.js"), Some("excluded"));
        assert_eq!(
            w.left_out_reason("node_modules/openai/index.js"),
            Some("node_modules")
        );
        assert_eq!(w.left_out_reason("web/fixtures2/a.js"), None);
        assert_eq!(w.left_out_reason("web/b.js"), None);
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

    #[test]
    fn every_language_counted_and_not_read_has_a_name() {
        for ext in OTHER_SOURCES {
            assert_ne!(
                language_named(&format!(".{ext}")),
                "another language",
                "{ext}"
            );
        }
        assert_eq!(language_named(".cs"), "C#");
        assert_eq!(language_named(".cpp"), language_named(".cc"));
    }
}
