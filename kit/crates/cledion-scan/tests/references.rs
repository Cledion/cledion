//! An SDK method passed by reference to a retry helper, `functools.partial` or a thread is a
//! call at the call it is passed to; a method bound in JavaScript (`.bind(...)`) is the method.
//! smolagents' shape: each model class makes its client in `create_client`, and calls
//! `self.retryer(self.client.chat.completions.create, **kwargs)`.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::Addition;
use cledion_scan::model::{FoundBy, LeadState, ModelRef, RejectionCode, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path, additions: Vec<Addition>) -> ScanFile {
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
        additions,
        ..Options::default()
    };
    cledion_scan::scan(
        root,
        "references",
        "2026-12-09T00:00:00Z".into(),
        &opts,
        &cx,
    )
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

/// Every call site: path, line, function, library and method, sorted.
fn sites(file: &ScanFile) -> Vec<(String, u32, String, String, String)> {
    let mut out: Vec<(String, u32, String, String, String)> = file
        .call_sites
        .iter()
        .map(|s| {
            (
                s.path.clone(),
                s.line,
                s.function.clone(),
                s.library.clone(),
                s.method.clone(),
            )
        })
        .collect();
    out.sort();
    out
}

fn site(
    path: &str,
    line: u32,
    function: &str,
    library: &str,
    method: &str,
) -> (String, u32, String, String, String) {
    (
        path.into(),
        line,
        function.into(),
        library.into(),
        method.into(),
    )
}

const MODELS: &str = r#"import tenacity
from openai import OpenAI


class ApiModel:
    def __init__(self, client=None):
        self.client = client or self.create_client()
        self.retryer = tenacity.Retrying(stop=tenacity.stop_after_attempt(3))

    def create_client(self):
        raise NotImplementedError


class OpenAIServerModel(ApiModel):
    def create_client(self):
        return OpenAI(base_url="http://localhost:8000/v1")

    def generate(self, messages, **kwargs):
        completion_kwargs = {"model": "m", "messages": messages, **kwargs}
        response = self.retryer(
            self.client.chat.completions.create, **completion_kwargs
        )
        return response


class BedrockModel(ApiModel):
    def create_client(self):
        import boto3

        return boto3.client("bedrock-runtime")

    def generate(self, messages):
        return self.retryer(self.client.converse, modelId="model-x", messages=messages)
"#;

const THREADS: &str = r#"import asyncio
import functools

import anthropic

client = anthropic.Anthropic()


async def summarise(text):
    fn = functools.partial(client.messages.create, model="claude-x", max_tokens=100)
    return await asyncio.to_thread(fn, messages=[{"role": "user", "content": text}])


async def label(text):
    return await asyncio.to_thread(client.messages.create, model="claude-x", max_tokens=5, messages=[])
"#;

const BOUND: &str = r#"import OpenAI from "openai";
import pRetry from "p-retry";

const openai = new OpenAI();

export async function ask(messages: unknown[]) {
  const create = openai.chat.completions.create.bind(openai.chat.completions);
  return pRetry(() => create({ model: "gpt-x", messages }), { retries: 3 });
}
"#;

#[test]
fn a_method_passed_by_reference_is_a_call_where_it_is_passed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("agents/models.py", MODELS),
            ("agents/threads.py", THREADS),
            ("web/ask.ts", BOUND),
        ],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        sites(&file),
        [
            site(
                "agents/models.py",
                20,
                "OpenAIServerModel.generate",
                "openai",
                "chat.completions.create"
            ),
            site(
                "agents/models.py",
                33,
                "BedrockModel.generate",
                "boto3",
                "converse"
            ),
            site(
                "agents/threads.py",
                10,
                "summarise",
                "anthropic",
                "messages.create"
            ),
            site(
                "agents/threads.py",
                15,
                "label",
                "anthropic",
                "messages.create"
            ),
            site("web/ask.ts", 8, "ask", "openai", "chat.completions.create"),
        ]
    );
    // The call is read with the arguments it is passed with.
    let bedrock = file
        .call_sites
        .iter()
        .find(|s| s.library == "boto3")
        .unwrap();
    assert_eq!(bedrock.model, ModelRef::Literal("model-x".into()));
    assert!(file
        .leads
        .iter()
        .all(|l| l.state == LeadState::ExplainedByScan));
}

#[test]
fn an_entry_on_the_helper_is_matched_by_the_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("agents/models.py", MODELS)]);
    let file = scan(
        &root,
        vec![Addition {
            path: "agents/models.py".into(),
            line: 20,
            text: "response = self.retryer(".into(),
            call: "self.retryer".into(),
            library: "openai".into(),
            method: "chat.completions.create".into(),
            explains: vec!["agents/models.py:2".into()],
            reason: None,
        }],
    );
    let rejected: Vec<RejectionCode> = file.additions_rejected.iter().map(|r| r.code).collect();
    assert!(rejected.is_empty(), "{rejected:?}");
    let at: Vec<(u32, FoundBy)> = file
        .call_sites
        .iter()
        .map(|s| (s.line, s.found_by))
        .collect();
    assert_eq!(at, [(20, FoundBy::Scan), (33, FoundBy::Scan)]);
}
