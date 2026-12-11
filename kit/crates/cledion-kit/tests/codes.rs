//! Every code the tool's source names leaves it as `^[a-z0-9_]+$`. The
//! envelopes and files of the other tests are checked the same way (`support`).

mod support;

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    support::every_path(dir)
        .into_iter()
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "rs"))
        .collect()
}

/// The string literal opening each argument list that follows `call` in `text`, if any.
fn literals_after<'a>(text: &'a str, call: &str) -> Vec<&'a str> {
    text.match_indices(call)
        .filter_map(|(i, _)| {
            let rest = text[i + call.len()..].trim_start().strip_prefix('"')?;
            Some(&rest[..rest.find('"')?])
        })
        .collect()
}

fn codes_in(dir: &str, calls: &[&str]) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for file in rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join(dir)) {
        let text = std::fs::read_to_string(&file).expect("read");
        // A module's tests may name codes on purpose in another case.
        let source = text
            .split_once("#[cfg(test)]\nmod tests")
            .map_or(text.as_str(), |(source, _)| source);
        for call in calls {
            for code in literals_after(source, call) {
                out.push((file.clone(), code.to_string()));
            }
        }
    }
    out
}

#[test]
fn every_code_the_tool_names_is_lower_snake_case() {
    let calls = [
        "refused(",
        "usage(",
        "\"code\": ",
        "not_probed(",
        "code: Some(",
    ];
    let codes = codes_in("src", &calls);
    assert!(
        codes.len() > 50,
        "the scan finds the codes: {}",
        codes.len()
    );
    for (file, code) in &codes {
        assert!(support::snake(code), "{}: {code:?}", file.display());
    }
}

#[test]
fn every_code_the_engine_refuses_with_leaves_the_tool_in_lower_snake_case() {
    // The tool lowercases the engine's codes at its boundary (`failure::code_of`), so an engine
    // code passes when it is upper snake case.
    let codes = codes_in("../cledion-engine/src", &["refused("]);
    assert!(
        codes.len() > 20,
        "the scan finds the codes: {}",
        codes.len()
    );
    for (file, code) in &codes {
        let upper_snake = !code.is_empty()
            && code
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        assert!(upper_snake, "{}: {code:?}", file.display());
    }
}

#[test]
fn every_code_the_report_refuses_with_is_in_the_skills_table() {
    let skill = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("SKILL.md"))
        .expect("SKILL.md");
    let table = skill
        .split_once("## Codes to expect")
        .expect("the codes table")
        .1;
    let codes: Vec<String> = codes_in("src/commands", &["refused("])
        .into_iter()
        .filter(|(file, _)| file.ends_with("report.rs"))
        .map(|(_, code)| code)
        .collect();
    assert!(codes.len() >= 4, "the scan finds the codes: {codes:?}");
    for code in codes {
        assert!(
            table.contains(&format!("`{code}`")),
            "{code} is not in SKILL.md"
        );
    }
}

fn skill() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("SKILL.md"))
        .expect("SKILL.md")
}

/// SKILL.md's init step, its line breaks collapsed.
fn init_step(skill: &str) -> String {
    skill
        .split_once("1. **Make the folder.**")
        .and_then(|(_, rest)| rest.split_once("2. **"))
        .expect("the init step")
        .0
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn the_skill_says_what_content_and_its_refusal_do() {
    let skill = skill();
    let (_, table) = skill
        .split_once("## Codes to expect")
        .expect("the codes table");
    let init = init_step(&skill);
    for said in [
        "[--content redacted|none]",
        "`redacted` (the default)",
        "`none` stores",
        "`content_not_stored` (exit 1)",
    ] {
        assert!(init.contains(said), "{said} is not in init's step");
    }
    let row = table
        .lines()
        .find(|l| l.starts_with("| `content_not_stored` |"))
        .expect("content_not_stored in the codes table");
    assert!(row.starts_with("| `content_not_stored` | 1 |"), "{row}");
    assert!(row.contains("content = \"none\""), "{row}");
}

#[test]
fn the_skill_says_what_none_keeps_and_what_a_none_read_clears() {
    let init = init_step(&skill());
    for said in [
        "external trace and span ids",
        "process key",
        "prompt's name and version",
        "span name",
        "provider",
        "keyed hashes of the user and session groups",
        "A `none` read clears content only when it writes rows",
        "frozen cases, imported predictions and labels stay until `close`",
    ] {
        assert!(init.contains(said), "{said} is not in init's step");
    }
    assert!(
        !init.contains("none of them, only"),
        "init's step says `none` keeps less than it does"
    );
}

/// A doc of the kit, by its path from this crate, its line breaks collapsed.
fn doc(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The tsconfig shapes the scan does not follow are named in the skill, `kit/AGENTS.md` and
/// `kit/README.md`, beside the aliases and re-exports it does: an agent that reads a zero there
/// knows to search.
#[test]
fn the_docs_name_the_tsconfig_shapes_the_scan_does_not_follow() {
    for rel in ["SKILL.md", "../../AGENTS.md", "../../README.md"] {
        let text = doc(rel);
        for said in [
            "A `tsconfig.json`'s `extends` is not followed.",
            "Only the nearest `tsconfig.json` or `jsconfig.json` that declares \
             `compilerOptions.paths` is read, so the aliases a `tsconfig.base.json` declares \
             are not.",
            "A namespace re-export (`export * as ns from \"./client\"`) is not followed.",
        ] {
            assert!(text.contains(said), "{rel} does not say: {said}");
        }
    }
}
