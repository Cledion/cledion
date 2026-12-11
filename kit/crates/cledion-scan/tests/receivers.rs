//! A call is an SDK's call only when its receiver resolves to that SDK's client (made in the
//! file, returned to it, or a parameter whose type names the SDK's class), or it is a
//! module-level function of the SDK. A call that only ends in one of the SDK's method names
//! (`sms.messages.create` in a file that imports anthropic) is none: the file's import stays a
//! lead.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{LeadState, ScanFile};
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
    cledion_scan::scan(root, "receivers", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// A text-message client's `messages.create` (line 12) beside a real Anthropic call (line 7).
const NOTIFY_PY: &str = "from anthropic import Anthropic\n\nclaude = Anthropic(timeout=20)\n\n\ndef summarise(text):\n    reply = claude.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[{\"role\": \"user\", \"content\": text}])\n    return reply.content[0].text\n\n\ndef text_out(sms, number, text):\n    sms.messages.create(to=number, body=summarise(text))\n";
/// A store's own `embeddings.create` (line 8) beside a real OpenAI call (line 7).
const STORE_PY: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef save(store, text):\n    vector = client.embeddings.create(model=\"text-embedding-3-small\", input=text).data[0].embedding\n    store.embeddings.create(text=text, vector=vector)\n";
/// Another provider's client passed in, in a file that imports openai for its error only.
const FALLBACK_PY: &str = "from openai import RateLimitError\n\n\ndef ask(groq_client, prompt):\n    try:\n        reply = groq_client.chat.completions.create(model=\"llama-3.3-70b\", messages=[{\"role\": \"user\", \"content\": prompt}], timeout=10)\n    except RateLimitError:\n        return \"\"\n    return reply.choices[0].message.content\n";
/// A client passed in with no type: a known limit, its import a lead.
const UNTYPED_PY: &str = "import anthropic\n\n\ndef ask(client, text):\n    return client.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[{\"role\": \"user\", \"content\": text}])\n";
/// Clients passed in with a type that names the SDK's class: calls (lines 8, 12 and 20).
const TYPED_PY: &str = "from typing import Optional\n\nfrom anthropic import Anthropic\nfrom openai import AsyncOpenAI\n\n\nasync def draft(client: AsyncOpenAI, text):\n    return await client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])\n\n\ndef review(claude: Optional[Anthropic], text):\n    return claude.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[{\"role\": \"user\", \"content\": text}])\n\n\nclass Bot:\n    def __init__(self, client: \"Anthropic\"):\n        self.client = client\n\n    def ask(self, text):\n        return self.client.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[])\n";
/// TypeScript: a typed client (line 5) and a text-message client (line 9).
const NOTIFY_TS: &str = "import Anthropic from \"@anthropic-ai/sdk\";\nimport twilio from \"twilio\";\n\nexport async function ask(client: Anthropic, text: string) {\n  return client.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: text }] });\n}\n\nexport async function textOut(sms: twilio.Twilio, to: string, body: string) {\n  return sms.messages.create({ to, body });\n}\n";

#[test]
fn a_call_is_an_sdks_only_when_its_receiver_is_that_sdks_client() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/notify.py", NOTIFY_PY),
            ("app/store.py", STORE_PY),
            ("app/fallback.py", FALLBACK_PY),
            ("app/untyped.py", UNTYPED_PY),
            ("app/typed.py", TYPED_PY),
            ("web/notify.ts", NOTIFY_TS),
        ],
    );
    let file = scan(&root);
    let mut sites: Vec<(String, u32, String)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line, s.library.clone()))
        .collect();
    sites.sort();
    let site = |p: &str, l: u32, lib: &str| (p.to_string(), l, lib.to_string());
    assert_eq!(
        sites,
        [
            site("app/notify.py", 7, "anthropic"),
            site("app/store.py", 7, "openai"),
            site("app/typed.py", 8, "openai"),
            site("app/typed.py", 12, "anthropic"),
            site("app/typed.py", 20, "anthropic"),
            site("web/notify.ts", 5, "@anthropic-ai/sdk"),
        ]
    );
    // What is no call stays a lead to read.
    let open: Vec<(String, u32)> = file
        .leads
        .iter()
        .filter(|l| l.state == LeadState::NotExplained)
        .map(|l| (l.path.clone(), l.line))
        .collect();
    assert!(
        open.contains(&("app/fallback.py".to_string(), 1)),
        "{open:?}"
    );
    assert!(
        open.contains(&("app/untyped.py".to_string(), 1)),
        "{open:?}"
    );
}
