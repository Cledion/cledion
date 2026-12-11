//! A client made in one module reaches its callers through a module that re-exports it
//! (`export { openai } from "./client"`, `export { openai as llm } from`, `export * from`), and
//! through the path aliases a `tsconfig.json` declares (`compilerOptions.paths`), beyond `@/`
//! and `~/`.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ScanFile;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(root, "reexports", "2026-12-10T00:00:00Z".into(), &opts, &cx)
        .unwrap()
        .file
}

fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

fn sites(file: &ScanFile) -> Vec<(String, u32, String)> {
    let mut out: Vec<(String, u32, String)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line, s.library.clone()))
        .collect();
    out.sort();
    out
}

fn site(path: &str, line: u32, library: &str) -> (String, u32, String) {
    (path.into(), line, library.into())
}

const CLIENT_TS: &str =
    "import OpenAI from \"openai\";\n\nexport const openai = new OpenAI({ timeout: 20000 });\n";
const MODELS_TS: &str = "import Anthropic from \"@anthropic-ai/sdk\";\n\nexport const claude = new Anthropic({ timeout: 20000 });\n";
/// The library's index re-exports both modules' clients.
const INDEX_TS: &str =
    "export { openai, openai as llm } from \"./client\";\nexport * from \"./models\";\n";
/// Calls on lines 4, 8 and 12.
const ROUTE_TS: &str = "import { claude, llm, openai } from \"../lib\";

export async function summarize(text: string) {
  return openai.chat.completions.create({ model: \"gpt-4o-mini\", messages: [{ role: \"user\", content: text }] });
}

export async function review(text: string) {
  return claude.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: text }] });
}

export async function draft(text: string) {
  return llm.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
}
";

#[test]
fn a_client_a_module_re_exports_is_followed_to_its_callers() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/lib/client.ts", CLIENT_TS),
            ("web/lib/models.ts", MODELS_TS),
            ("web/lib/index.ts", INDEX_TS),
            ("web/app/route.ts", ROUTE_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("web/app/route.ts", 4, "openai"),
            site("web/app/route.ts", 8, "@anthropic-ai/sdk"),
            site("web/app/route.ts", 12, "openai"),
        ]
    );
}

/// The aliases, with the comments and trailing commas a `tsconfig.json` may hold.
const TSCONFIG: &str = r##"{
  // Paths the apps import by alias.
  "compilerOptions": {
    "baseUrl": ".",
    /* one for each package */
    "paths": {
      "#ai/*": ["packages/ai/src/*"],
      "@shared/*": ["packages/shared/src/*",],
    },
  },
}
"##;
const AI_TS: &str =
    "import OpenAI from \"openai\";\n\nexport const ai = new OpenAI({ timeout: 20000 });\n";
const SHARED_TS: &str =
    "import Anthropic from \"@anthropic-ai/sdk\";\n\nexport default new Anthropic({ timeout: 20000 });\n";
/// Calls on lines 5 and 9.
const PAGE_TS: &str = "import claude from \"@shared/anthropic\";
import { ai } from \"#ai/client\";

export async function ask(text: string) {
  return ai.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
}

export async function check(text: string) {
  return claude.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [] });
}
";

#[test]
fn a_client_imported_through_a_tsconfig_alias_is_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("tsconfig.json", TSCONFIG),
            ("packages/ai/src/client.ts", AI_TS),
            ("packages/shared/src/anthropic.ts", SHARED_TS),
            ("apps/web/page.ts", PAGE_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("apps/web/page.ts", 5, "openai"),
            site("apps/web/page.ts", 9, "@anthropic-ai/sdk"),
        ]
    );
}
