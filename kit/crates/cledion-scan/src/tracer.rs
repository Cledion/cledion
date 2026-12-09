//! Where the tracer's one line goes: the file the scan believes starts the app.

use std::path::Path;

use crate::model::TracerEntry;
use crate::walk::read_text;

/// What to do with the file the scan found: start it under OpenTelemetry's launcher, as the
/// capture recipe's guides in the kit's repository show. No line goes in the app's code.
pub const PYTHON_LINE: &str = "no code change: start it under opentelemetry-instrument, as \
    capture/guides/python-openai.md or capture/guides/anthropic.md in the kit's repository says";
pub const NODE_LINE: &str = "no code change: start it with node --require \
    @opentelemetry/auto-instrumentations-node/register, as capture/guides/node.md in the kit's \
    repository says";
const MAX_CANDIDATES: usize = 3;

/// What the analysis saw in one Python file, for the choice.
pub struct PythonFile<'a> {
    pub rel: &'a str,
    pub main_guard: bool,
    pub web_app: bool,
}

/// Python: a file that makes a FastAPI or Flask app, then one with `if __name__ == "__main__"`,
/// then `main.py`, `app.py`, `manage.py`, `wsgi.py`, `asgi.py`. A web app comes first: a server
/// imports it, and a main guard is as often a script beside the app. The first kind that has
/// files decides; one file is sure, more are candidates (the shallowest first).
pub fn python(files: &[PythonFile<'_>]) -> Option<TracerEntry> {
    if files.is_empty() {
        return None;
    }
    let named = |n: &'static str| move |f: &&PythonFile<'_>| f.rel.rsplit('/').next() == Some(n);
    let kinds: Vec<Vec<&str>> = vec![
        files.iter().filter(|f| f.web_app).map(|f| f.rel).collect(),
        files
            .iter()
            .filter(|f| f.main_guard)
            .map(|f| f.rel)
            .collect(),
        files
            .iter()
            .filter(named("main.py"))
            .map(|f| f.rel)
            .collect(),
        files
            .iter()
            .filter(named("app.py"))
            .map(|f| f.rel)
            .collect(),
        files
            .iter()
            .filter(named("manage.py"))
            .map(|f| f.rel)
            .collect(),
        files
            .iter()
            .filter(named("wsgi.py"))
            .map(|f| f.rel)
            .collect(),
        files
            .iter()
            .filter(named("asgi.py"))
            .map(|f| f.rel)
            .collect(),
    ];
    let found = kinds
        .into_iter()
        .find(|k| !k.is_empty())
        .unwrap_or_default();
    Some(entry(found, PYTHON_LINE))
}

/// Node: each `package.json`'s `main`, or the file its `start` script runs.
pub fn node(root: &Path, package_jsons: &[String], has_js: bool) -> Option<TracerEntry> {
    if package_jsons.is_empty() && !has_js {
        return None;
    }
    let mut found: Vec<String> = Vec::new();
    for rel in package_jsons {
        let Ok(text) = read_text(&root.join(rel)) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
        let main = json
            .get("main")
            .and_then(|m| m.as_str())
            .map(str::to_string);
        let start = json
            .get("scripts")
            .and_then(|s| s.get("start"))
            .and_then(|s| s.as_str())
            .and_then(|s| {
                s.split_whitespace()
                    .find(|t| {
                        [".js", ".mjs", ".cjs", ".ts", ".mts", ".jsx", ".tsx"]
                            .iter()
                            .any(|e| t.ends_with(e))
                    })
                    .map(str::to_string)
            });
        if let Some(file) = main.or(start) {
            let file = file.trim_start_matches("./");
            let joined = if dir.is_empty() {
                file.to_string()
            } else {
                format!("{dir}/{file}")
            };
            if !found.contains(&joined) {
                found.push(joined);
            }
        }
    }
    let refs: Vec<&str> = found.iter().map(String::as_str).collect();
    Some(entry(refs, NODE_LINE))
}

fn entry(mut found: Vec<&str>, line: &str) -> TracerEntry {
    found.sort_by_key(|p| (p.matches('/').count(), p.to_string()));
    found.dedup();
    match found.as_slice() {
        [one] => TracerEntry {
            file: Some(one.to_string()),
            candidates: Vec::new(),
            line: line.to_string(),
        },
        _ => TracerEntry {
            file: None,
            candidates: found
                .iter()
                .take(MAX_CANDIDATES)
                .map(|s| s.to_string())
                .collect(),
            line: line.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_web_app_wins_over_a_main_guard() {
        let files = [
            PythonFile {
                rel: "app/server.py",
                main_guard: false,
                web_app: true,
            },
            PythonFile {
                rel: "tools/run.py",
                main_guard: true,
                web_app: false,
            },
        ];
        let e = python(&files).unwrap();
        assert_eq!(e.file.as_deref(), Some("app/server.py"));
        assert_eq!(e.line, PYTHON_LINE);
    }

    #[test]
    fn a_main_guard_wins_when_there_is_no_web_app() {
        let mut files = vec![
            PythonFile {
                rel: "main.py",
                main_guard: false,
                web_app: false,
            },
            PythonFile {
                rel: "tools/run.py",
                main_guard: true,
                web_app: false,
            },
        ];
        let e = python(&files).unwrap();
        assert_eq!(e.file.as_deref(), Some("tools/run.py"));
        // The guard wins only while no file makes a web app.
        files.push(PythonFile {
            rel: "web/app.py",
            main_guard: false,
            web_app: true,
        });
        let e = python(&files).unwrap();
        assert_eq!(e.file.as_deref(), Some("web/app.py"));
    }

    #[test]
    fn several_of_a_kind_are_candidates_shallowest_first() {
        let files: Vec<PythonFile<'_>> = ["a/b/c.py", "x.py", "a/y.py", "z.py"]
            .iter()
            .map(|r| PythonFile {
                rel: r,
                main_guard: true,
                web_app: false,
            })
            .collect();
        let e = python(&files).unwrap();
        assert_eq!(e.file, None);
        assert_eq!(e.candidates, ["x.py", "z.py", "a/y.py"]);
    }

    #[test]
    fn node_reads_main_then_the_start_script() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("web")).unwrap();
        std::fs::write(
            dir.path().join("web/package.json"),
            r#"{"scripts": {"start": "node --enable-x server/index.js"}}"#,
        )
        .unwrap();
        let e = node(dir.path(), &["web/package.json".to_string()], true).unwrap();
        assert_eq!(e.file.as_deref(), Some("web/server/index.js"));
        assert_eq!(e.line, NODE_LINE);
    }

    /// Each line names only what the public repository holds: the OpenTelemetry launcher, and a
    /// guide under `capture/guides/` that exists and shows that launcher.
    #[test]
    fn each_line_names_the_launcher_and_a_guide_the_repository_holds() {
        let guides = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../capture/guides");
        for (line, launcher) in [
            (PYTHON_LINE, "opentelemetry-instrument"),
            (
                NODE_LINE,
                "--require @opentelemetry/auto-instrumentations-node/register",
            ),
        ] {
            assert!(line.contains(launcher), "{line}");
            let named: Vec<&str> = line
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter_map(|w| w.strip_prefix("capture/guides/"))
                .collect();
            assert!(!named.is_empty(), "no guide named: {line}");
            for guide in named {
                let text = std::fs::read_to_string(guides.join(guide)).unwrap();
                assert!(text.contains(launcher), "{guide} does not show {launcher}");
            }
        }
    }
}
