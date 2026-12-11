//! Provider addresses: a string literal holding a provider's address is a lead, so a raw HTTP
//! call that imports no AI library is still pointed at. Comments and docstrings make none.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, FoundBy, Lead, LeadKind, LeadState, ModelRef, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

struct Bundled {
    rules: rules::MoveRules,
    estimates: estimates::Estimates,
    money: defaults::MoneyDefaults,
}

fn bundled() -> Bundled {
    Bundled {
        rules: rules::bundled().unwrap(),
        estimates: estimates::bundled().unwrap(),
        money: defaults::bundled().unwrap(),
    }
}

fn scan(root: &Path, additions: Vec<Addition>) -> ScanFile {
    let b = bundled();
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let opts = Options {
        threads: 2,
        additions,
        ..Options::default()
    };
    cledion_scan::scan(root, "urls", "2026-12-08T00:00:00Z".into(), &opts, &cx)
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

fn lead(
    kind: LeadKind,
    path: &str,
    line: u32,
    library: &str,
    priced: bool,
    state: LeadState,
) -> Lead {
    Lead {
        path: path.into(),
        line,
        library: library.into(),
        priced,
        state,
        kind,
        no_call: None,
    }
}

/// A provider-address lead.
fn url(path: &str, line: u32, library: &str, priced: bool, state: LeadState) -> Lead {
    lead(LeadKind::ProviderUrl, path, line, library, priced, state)
}

#[test]
fn a_raw_post_to_a_provider_is_a_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/raw.py",
            "import httpx\n\n\ndef ask(text):\n    return httpx.post(\"https://api.openai.com/v1/chat/completions\", json={\"model\": \"gpt-4o-mini\"})\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert!(file.call_sites.is_empty(), "{:?}", file.call_sites);
    assert_eq!(
        file.leads,
        [url(
            "app/raw.py",
            5,
            "openai",
            true,
            LeadState::NotExplained
        )]
    );
}

/// Line 7 of `app/post.py` below, trimmed.
const POST_LINE: &str =
    "return httpx.post(OPENAI_URL, json={\"model\": \"gpt-4o-mini\", \"messages\": []})";

#[test]
fn an_address_in_a_constants_file_is_explained_by_the_post_that_uses_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/settings.py",
                "OPENAI_URL = \"https://api.openai.com/v1/chat/completions\"\n",
            ),
            (
                "app/post.py",
                "import httpx\n\nfrom app.settings import OPENAI_URL\n\n\ndef ask(text):\n    return httpx.post(OPENAI_URL, json={\"model\": \"gpt-4o-mini\", \"messages\": []})\n",
            ),
        ],
    );
    let file = scan(
        &root,
        vec![Addition {
            path: "app/post.py".into(),
            line: 7,
            text: POST_LINE.into(),
            call: "httpx.post".into(),
            library: "openai".into(),
            method: "chat.completions.create".into(),
            explains: vec!["app/settings.py:1".into()],
            reason: None,
        }],
    );
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    assert_eq!(file.call_sites.len(), 1, "{:?}", file.call_sites);
    assert_eq!(file.call_sites[0].found_by, FoundBy::Agent);
    assert_eq!(file.call_sites[0].path, "app/post.py");
    assert_eq!(
        file.leads,
        [url(
            "app/settings.py",
            1,
            "openai",
            true,
            LeadState::ExplainedByAgent
        )]
    );
}

#[test]
fn a_typescript_fetch_to_anthropic_is_a_lead_of_its_sdk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "web/raw.ts",
            "export async function ask(text: string) {\n  return fetch(\"https://api.anthropic.com/v1/messages\", { method: \"POST\", body: text });\n}\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [url(
            "web/raw.ts",
            2,
            "@anthropic-ai/sdk",
            true,
            LeadState::NotExplained
        )]
    );
}

#[test]
fn comments_docstrings_and_bare_strings_make_no_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/notes.py",
                "\"\"\"Calls https://api.openai.com/v1/chat/completions.\"\"\"\n\n# https://api.anthropic.com/v1/messages\n\n\ndef f():\n    \"\"\"See https://api.groq.com/openai/v1.\"\"\"\n    \"https://generativelanguage.googleapis.com/v1beta\"\n    return 1\n",
            ),
            (
                "web/notes.ts",
                "// https://api.openai.com/v1/chat/completions\n/* https://api.anthropic.com/v1/messages */\nexport const one = 1;\n",
            ),
        ],
    );
    let file = scan(&root, Vec::new());
    assert!(file.leads.is_empty(), "{:?}", file.leads);
}

#[test]
fn an_address_beside_a_call_the_scan_finds_stays_unexplained() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/both.py",
            "from openai import OpenAI\n\nclient = OpenAI(base_url=\"https://api.openai.com/v1\")\n\n\ndef ask(text):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(file.call_sites.len(), 1);
    assert_eq!(file.call_sites[0].found_by, FoundBy::Scan);
    assert_eq!(
        file.leads,
        [
            lead(
                LeadKind::Import,
                "app/both.py",
                1,
                "openai",
                true,
                LeadState::ExplainedByScan
            ),
            url("app/both.py", 3, "openai", true, LeadState::NotExplained),
        ]
    );
}

#[test]
fn an_unpriced_provider_address_is_a_lead_not_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/fast.py", "GROQ = \"https://api.groq.com/openai/v1\"\n")],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [url(
            "app/fast.py",
            1,
            "groq",
            false,
            LeadState::NotExplained
        )]
    );
}

#[test]
fn bedrock_needs_both_parts_and_ollama_its_port() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/hosts.py",
            "A = \"https://bedrock-runtime.us-east-1.amazonaws.com/model/m/invoke\"\nB = \"https://bedrock-runtime.example.test/model/m/invoke\"\nC = \"https://s3.amazonaws.com/bucket\"\nD = \"http://localhost:11434/api/chat\"\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [
            url("app/hosts.py", 1, "boto3", true, LeadState::NotExplained),
            url("app/hosts.py", 4, "ollama", false, LeadState::NotExplained),
        ]
    );
}

#[test]
fn only_the_host_of_an_address_is_matched() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/hosts.py",
            "A = \"https://example.test/docs/api.openai.com\"\nB = \"api.anthropic.com\"\nC = \"https://user@api.groq.com:443/openai/v1\"\nD = \"https://example.test/?next=http://localhost:11434\"\nE = \"see api.openai.com/v1 for the docs\"\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [
            url(
                "app/hosts.py",
                2,
                "anthropic",
                true,
                LeadState::NotExplained
            ),
            url("app/hosts.py", 3, "groq", false, LeadState::NotExplained),
        ]
    );
}

/// A bare host whose query holds a full address: the host is the bare one, never the query's.
#[test]
fn an_address_in_a_bare_hosts_query_is_not_its_host() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/hosts.py",
            "A = \"api.openai.com/v1?next=https://example.test/back\"\nB = \"example.test/start?next=https://api.anthropic.com/v1\"\nC = \"api.groq.com#see=http://example.test\"\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [
            url("app/hosts.py", 1, "openai", true, LeadState::NotExplained),
            url("app/hosts.py", 3, "groq", false, LeadState::NotExplained),
        ]
    );
}

/// A text that starts with a path, not a host: the address after it is read, as before.
#[test]
fn an_address_after_a_path_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "web/proxy.ts",
            "export async function go() {\n  return fetch(\"/api/proxy?target=https://api.openai.com/v1/chat/completions\");\n}\nexport const DOC = \"docs/x at https://api.anthropic.com/v1/messages\";\nexport const BARE = \"api.groq.com/openai/v1?next=https://api.openai.com/v1\";\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [
            url("web/proxy.ts", 2, "openai", true, LeadState::NotExplained),
            url(
                "web/proxy.ts",
                4,
                "@anthropic-ai/sdk",
                true,
                LeadState::NotExplained
            ),
            url(
                "web/proxy.ts",
                5,
                "groq-sdk",
                false,
                LeadState::NotExplained
            ),
        ]
    );
}

/// A local server's address with no scheme, `localhost` or an IP address and a port: the host is
/// that server, never an address in its query.
#[test]
fn a_local_hosts_query_is_not_its_host() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/local.py",
            "A = \"localhost:11434/v1?fallback=https://api.openai.com/v1\"\nB = \"127.0.0.1:11434/api/chat?next=https://api.anthropic.com/v1\"\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [
            url("app/local.py", 1, "ollama", false, LeadState::NotExplained),
            url("app/local.py", 2, "ollama", false, LeadState::NotExplained),
        ]
    );
}

#[test]
fn a_host_built_from_a_variable_is_still_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/templated.py",
                "A = f\"https://{resource}.openai.azure.com/openai/deployments\"\nB = f\"https://bedrock-runtime.{region}.amazonaws.com/model/m/invoke\"\nC = f\"http://{host}:11434/api/chat\"\nD = f\"https://api.openai.com/{version}/docs/api.anthropic.com\"\nE = f\"https://example.test/{path}/api.openai.com\"\n",
            ),
            (
                "web/templated.ts",
                "export const a = `https://${resource}.openai.azure.com/openai/deployments`;\nexport const b = `https://bedrock-runtime.${region}.amazonaws.com/model/m/invoke`;\nexport const c = `http://${host}:11434/api/chat`;\nexport const d = `https://api.openai.com/${version}/docs/api.anthropic.com`;\nexport const e = `https://example.test/${path}/api.openai.com`;\n",
            ),
        ],
    );
    let file = scan(&root, Vec::new());
    let not = LeadState::NotExplained;
    assert_eq!(
        file.leads,
        [
            url("app/templated.py", 1, "openai", true, not),
            url("app/templated.py", 2, "boto3", true, not),
            url("app/templated.py", 3, "ollama", false, not),
            url("app/templated.py", 4, "openai", true, not),
            url("web/templated.ts", 1, "openai", true, not),
            url(
                "web/templated.ts",
                2,
                "@aws-sdk/client-bedrock-runtime",
                true,
                not
            ),
            url("web/templated.ts", 3, "ollama", false, not),
            url("web/templated.ts", 4, "openai", true, not),
        ]
    );
}

#[test]
fn a_parenthesised_bare_string_makes_no_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/notes.py",
                "def f():\n    (\"https://api.openai.com/v1/chat/completions\")\n    ((\"https://api.anthropic.com/v1/\" \"messages\"))\n    return 1\n",
            ),
            (
                "web/notes.ts",
                "(\"https://api.openai.com/v1/chat/completions\");\nexport const one = 1;\n",
            ),
        ],
    );
    let file = scan(&root, Vec::new());
    assert!(file.leads.is_empty(), "{:?}", file.leads);
}

#[test]
fn an_address_is_read_in_each_part_of_a_concatenation_and_never_across_them() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/split.py",
                "A = (\"https://api.\" \"openai.com/v1\")\nB = (\"https://api.openai.com/v1\" \"/chat\")\n",
            ),
            (
                "web/split.ts",
                "\"https://api.openai.com/v1\";\nexport const c = \"https://api.\" + \"openai.com\";\n",
            ),
        ],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [url(
            "app/split.py",
            2,
            "openai",
            true,
            LeadState::NotExplained
        )]
    );
}

/// A raw `fetch` to Anthropic's address on line 2; the model comes from a parameter.
const RAW_FETCH: &str = "export async function ask(model: string, text: string) {\n  const res = await fetch(\"https://api.anthropic.com/v1/messages\", {\n    method: \"POST\",\n    body: JSON.stringify({ model, max_tokens: 64, messages: [{ role: \"user\", content: text }] }),\n  });\n  return res.json();\n}\n";

/// A raw `httpx.post` (line 7) to OpenAI's address (line 3); the model comes from a parameter.
const RAW_HTTPX: &str = "import httpx\n\nURL = \"https://api.openai.com/v1/chat/completions\"\n\n\ndef draft(model, text):\n    return httpx.post(URL, json={\"model\": model, \"messages\": [{\"role\": \"user\", \"content\": text}]})\n";

/// Line 7 of `RAW_HTTPX`, trimmed.
const RAW_HTTPX_LINE: &str = "return httpx.post(URL, json={\"model\": model, \"messages\": [{\"role\": \"user\", \"content\": text}]})";

#[test]
fn a_raw_call_found_through_an_entry_takes_its_provider_from_the_library() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/rawFetch.ts", RAW_FETCH),
            ("app/rawhttp.py", RAW_HTTPX),
        ],
    );
    let file = scan(
        &root,
        vec![
            Addition {
                path: "web/rawFetch.ts".into(),
                line: 2,
                text: "const res = await fetch(\"https://api.anthropic.com/v1/messages\", {".into(),
                call: "fetch".into(),
                library: "@anthropic-ai/sdk".into(),
                method: "messages.create".into(),
                explains: vec!["web/rawFetch.ts:2".into()],
                reason: None,
            },
            Addition {
                path: "app/rawhttp.py".into(),
                line: 7,
                text: RAW_HTTPX_LINE.into(),
                call: "httpx.post".into(),
                library: "openai".into(),
                method: "chat.completions.create".into(),
                explains: vec!["app/rawhttp.py:3".into()],
                reason: None,
            },
        ],
    );
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    let mut read: Vec<(&str, FoundBy, &str, &str)> = file
        .call_sites
        .iter()
        .map(|s| {
            (
                s.path.as_str(),
                s.found_by,
                s.library.as_str(),
                s.provider.as_str(),
            )
        })
        .collect();
    read.sort_by_key(|r| r.0);
    assert_eq!(
        read,
        [
            ("app/rawhttp.py", FoundBy::Agent, "openai", "openai"),
            (
                "web/rawFetch.ts",
                FoundBy::Agent,
                "@anthropic-ai/sdk",
                "anthropic"
            ),
        ]
    );
    // The model stays what the scan reads: no literal here.
    assert!(
        file.call_sites.iter().all(|s| s.model == ModelRef::Unknown),
        "{:?}",
        file.call_sites
    );
}

#[test]
fn an_entry_explaining_an_address_may_point_at_an_sdk_call_of_another_family() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/compat.py",
            "from openai import OpenAI\n\nclient = OpenAI(base_url=\"https://api.anthropic.com/v1/\")\n\n\ndef ask(text):\n    return client.chat.completions.create(model=\"m\", messages=[])\n",
        )],
    );
    let file = scan(
        &root,
        vec![Addition {
            path: "app/compat.py".into(),
            line: 7,
            text: "return client.chat.completions.create(model=\"m\", messages=[])".into(),
            call: "client.chat.completions.create".into(),
            library: "anthropic".into(),
            method: "messages.create".into(),
            explains: vec!["app/compat.py:3".into()],
            reason: None,
        }],
    );
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    assert_eq!(file.call_sites.len(), 1, "{:?}", file.call_sites);
    assert_eq!(file.call_sites[0].found_by, FoundBy::Scan);
    assert_eq!(
        file.leads,
        [
            lead(
                LeadKind::Import,
                "app/compat.py",
                1,
                "openai",
                true,
                LeadState::ExplainedByScan
            ),
            url(
                "app/compat.py",
                3,
                "anthropic",
                true,
                LeadState::ExplainedByAgent
            ),
        ]
    );
}

/// An openai import (line 1), an Anthropic client the catalog knows (line 9) and an openai
/// address no call uses (line 5).
const CROSS: &str = "import openai\nfrom anthropic import Anthropic\n\nclient = Anthropic()\nURL = \"https://api.openai.com/v1/chat/completions\"\n\n\ndef ask(text):\n    return client.messages.create(model=\"m\", max_tokens=10, messages=[])\n";

#[test]
fn an_entry_on_another_familys_call_explains_its_addresses_never_its_imports() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/cross.py", CROSS)]);
    let entry = |explains: &[&str]| Addition {
        path: "app/cross.py".into(),
        line: 9,
        text: "return client.messages.create(model=\"m\", max_tokens=10, messages=[])".into(),
        call: "client.messages.create".into(),
        library: "openai".into(),
        method: "chat.completions.create".into(),
        explains: explains.iter().map(|s| s.to_string()).collect(),
        reason: None,
    };
    let rejected = |file: &ScanFile| -> Vec<(u32, &'static str)> {
        file.additions_rejected
            .iter()
            .map(|r| (r.index, r.code.as_str()))
            .collect()
    };
    let anthropic = lead(
        LeadKind::Import,
        "app/cross.py",
        2,
        "anthropic",
        true,
        LeadState::ExplainedByScan,
    );

    // The address alone: accepted, as an address may configure another family's client.
    let file = scan(&root, vec![entry(&["app/cross.py:5"])]);
    assert!(rejected(&file).is_empty(), "{:?}", file.additions_rejected);
    assert_eq!(
        file.leads,
        [
            lead(
                LeadKind::Import,
                "app/cross.py",
                1,
                "openai",
                true,
                LeadState::NotExplained
            ),
            anthropic.clone(),
            url(
                "app/cross.py",
                5,
                "openai",
                true,
                LeadState::ExplainedByAgent
            ),
        ]
    );

    // The import too: the call is Anthropic's, so the entry cannot explain an openai import.
    let file = scan(&root, vec![entry(&["app/cross.py:1", "app/cross.py:5"])]);
    assert_eq!(rejected(&file), [(0, "library_mismatch")]);
    assert_eq!(file.call_sites.len(), 1, "{:?}", file.call_sites);
    assert_eq!(file.call_sites[0].library, "anthropic");
    assert_eq!(
        file.leads,
        [
            lead(
                LeadKind::Import,
                "app/cross.py",
                1,
                "openai",
                true,
                LeadState::NotExplained
            ),
            anthropic,
            url("app/cross.py", 5, "openai", true, LeadState::NotExplained),
        ]
    );
}
