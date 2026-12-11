//! A client returned by a method or a factory function, in the same file or in another module:
//! its calls are found for every library, not only those whose method names give them away.
//! A bare `import boto3` is a lead only where a Bedrock or SageMaker runtime client is named or
//! a helper returns one.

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
    cledion_scan::scan(root, "factories", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// Every call site: path, line, library and method, sorted.
fn sites(file: &ScanFile) -> Vec<(String, u32, String, String)> {
    let mut out: Vec<(String, u32, String, String)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line, s.library.clone(), s.method.clone()))
        .collect();
    out.sort();
    out
}

fn site(path: &str, line: u32, library: &str, method: &str) -> (String, u32, String, String) {
    (path.into(), line, library.into(), method.into())
}

/// Every lead: path, line, library and state.
fn leads(file: &ScanFile) -> Vec<(String, u32, String, LeadState)> {
    file.leads
        .iter()
        .map(|l| (l.path.clone(), l.line, l.library.clone(), l.state))
        .collect()
}

fn lead(
    path: &str,
    line: u32,
    library: &str,
    state: LeadState,
) -> (String, u32, String, LeadState) {
    (path.into(), line, library.into(), state)
}

/// crewAI's shape: each provider class makes its client lazily in a method and calls through it.
const GEMINI: &str = r#"from google import genai


class GeminiCompletion:
    def __init__(self, api_key):
        self.api_key = api_key
        self._client = None

    def _get_sync_client(self):
        if self._client is None:
            self._client = genai.Client(api_key=self.api_key)
        return self._client

    def _get_async_client(self):
        return genai.Client(api_key=self.api_key)

    def call(self, contents):
        return self._get_sync_client().models.generate_content(model="gemini-x", contents=contents)

    async def acall(self, contents):
        client = self._get_async_client()
        return await client.aio.models.generate_content(model="gemini-x", contents=contents)
"#;

const BEDROCK: &str = r#"import boto3


class BedrockCompletion:
    def __init__(self, region):
        self.session = boto3.Session(region_name=region)

    def _get_sync_client(self):
        return self.session.client("bedrock-runtime")

    def call(self, messages):
        return self._get_sync_client().converse(modelId="model-x", messages=messages)
"#;

/// bedrock-chat's shape: one helper module makes the Bedrock client; the modules that call it
/// import only the helper.
const UTILS: &str = r#"import os

import boto3


def get_bedrock_runtime_client(region=None):
    region = region or os.environ.get("REGION")
    return boto3.client("bedrock-runtime", region_name=region)
"#;

const CHAT: &str = r#"from app.utils import get_bedrock_runtime_client


def reply(messages):
    client = get_bedrock_runtime_client()
    return client.converse(modelId="model-x", messages=messages)
"#;

const STREAM: &str = r#"from app.utils import get_bedrock_runtime_client


def stream(messages):
    return get_bedrock_runtime_client().converse_stream(modelId="model-x", messages=messages)
"#;

/// A module that imports boto3 for S3 and uses the helper for Bedrock: a lead, explained.
const JOBS: &str = r#"import boto3

from app.utils import get_bedrock_runtime_client

s3 = boto3.client("s3")


def summarise(body):
    return get_bedrock_runtime_client().invoke_model(modelId="model-x", body=body)
"#;

/// boto3 for storage only, in an app whose name and strings say "bedrock": no lead.
const STORAGE: &str = r#"import boto3

# The bedrock chat app keeps its conversations here.
TABLE = "bedrock-chat-conversations"
dynamo = boto3.resource("dynamodb")


def save(item):
    return dynamo.Table(TABLE).put_item(Item=item)
"#;

/// A TypeScript factory in one module, its client called in another that imports no SDK.
const TS_FACTORY: &str = r#"import OpenAI from "openai";

export function getClient() {
  return new OpenAI({ timeout: 20000 });
}
"#;

const TS_ROUTE: &str = r#"import { getClient } from "../lib/llm";

export async function POST(req: Request) {
  const body = await req.json();
  return getClient().chat.completions.create({ model: "gpt-x", messages: body.messages });
}
"#;

#[test]
fn a_client_a_method_returns_is_followed_for_every_library() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("providers/gemini.py", GEMINI),
            ("providers/bedrock.py", BEDROCK),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("providers/bedrock.py", 12, "boto3", "converse"),
            site(
                "providers/gemini.py",
                18,
                "google-genai",
                "models.generate_content"
            ),
            site(
                "providers/gemini.py",
                22,
                "google-genai",
                "aio.models.generate_content"
            ),
        ]
    );
    assert_eq!(
        leads(&file),
        [
            lead(
                "providers/bedrock.py",
                1,
                "boto3",
                LeadState::ExplainedByScan
            ),
            lead(
                "providers/gemini.py",
                1,
                "google-genai",
                LeadState::ExplainedByScan
            ),
        ]
    );
}

#[test]
fn a_client_a_helper_module_returns_is_followed_into_its_callers() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/utils.py", UTILS),
            ("app/chat.py", CHAT),
            ("app/stream.py", STREAM),
            ("app/jobs.py", JOBS),
            ("app/storage.py", STORAGE),
            ("web/lib/llm.ts", TS_FACTORY),
            ("web/app/route.ts", TS_ROUTE),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/chat.py", 6, "boto3", "converse"),
            site("app/jobs.py", 9, "boto3", "invoke_model"),
            site("app/stream.py", 5, "boto3", "converse_stream"),
            site("web/app/route.ts", 5, "openai", "chat.completions.create"),
        ]
    );
    // The helper's own imports are explained by the calls made through it; a module that
    // imports boto3 for storage alone is no lead.
    assert_eq!(
        leads(&file),
        [
            lead("app/jobs.py", 1, "boto3", LeadState::ExplainedByScan),
            lead("app/utils.py", 3, "boto3", LeadState::ExplainedByScan),
            lead("web/lib/llm.ts", 1, "openai", LeadState::ExplainedByScan),
        ]
    );
    // A client made in another module may carry a timeout the scan cannot read there.
    let route = file
        .call_sites
        .iter()
        .find(|s| s.path == "web/app/route.ts")
        .unwrap();
    assert!(route.facts.timeout_set || route.facts.timeout_may_be_set);
}
