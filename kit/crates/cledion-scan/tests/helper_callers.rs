//! A model call in a helper that several functions reach is counted once, and each function that
//! reaches it is a process, named by that function: through a method called on what a factory of
//! the repository returns (`provider = get_provider(name)`, `self.llm = Factory.create(config)`),
//! and up through functions called from one place each to the helper called from several.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;
use serde_json::{json, Value};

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
    cledion_scan::scan(root, "helpers", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// An entry as the `--add` file holds it, its `text` read from the file.
fn entry(root: &Path, mut v: Value) -> Addition {
    let path = v["path"].as_str().unwrap().to_string();
    let line = v["line"].as_u64().unwrap() as usize;
    let src = std::fs::read_to_string(root.join(path)).unwrap();
    v["text"] = src.split('\n').nth(line - 1).unwrap().trim().into();
    serde_json::from_value(v).unwrap()
}

/// The processes: key, the wrapper they were found through, and their calls as `path:line`.
fn processes(file: &ScanFile) -> Vec<(String, Option<String>, Vec<String>)> {
    let mut out: Vec<(String, Option<String>, Vec<String>)> = file
        .processes
        .iter()
        .map(|p| {
            let mut calls: Vec<String> = p
                .call_sites
                .iter()
                .map(|i| {
                    let s = &file.call_sites[*i as usize];
                    format!("{}:{}", s.path, s.line)
                })
                .collect();
            calls.sort();
            (p.key.clone(), p.via_wrapper.clone(), calls)
        })
        .collect();
    out.sort();
    out
}

/// The provider class makes the call; a factory returns it; one helper calls it, and three tasks
/// call the helper.
const PROVIDER_PY: &str = "from openai import AsyncOpenAI\n\n\nclass ChatProvider:\n    def __init__(self, model):\n        self.model = model\n        self.client = AsyncOpenAI(timeout=30)\n\n    @classmethod\n    def from_name(cls, name):\n        return cls(name)\n\n    async def get_reply(self, messages):\n        response = await self.client.chat.completions.create(model=self.model, messages=messages)\n        return response.choices[0].message.content\n";
const LLM_UTIL_PY: &str = "from research.llm.provider import ChatProvider\n\n\ndef get_provider(name):\n    return ChatProvider.from_name(name)\n\n\nasync def create_completion(messages, model=\"gpt-4o-mini\"):\n    provider = get_provider(model)\n    return await provider.get_reply(messages)\n";
const REPORT_PY: &str = "from research.utils.llm import create_completion\n\n\nasync def write_introduction(topic):\n    return await create_completion([{\"role\": \"user\", \"content\": \"Introduce \" + topic}])\n\n\nasync def write_conclusion(topic):\n    return await create_completion([{\"role\": \"user\", \"content\": \"Conclude \" + topic}])\n";
/// A task that also catches the library's errors: a lead of its own.
const QUERY_PY: &str = "import openai\n\nfrom research.utils.llm import create_completion\n\n\nasync def plan_queries(topic):\n    try:\n        plan = await create_completion([{\"role\": \"user\", \"content\": \"Plan searches for \" + topic}])\n    except openai.APIError:\n        return [topic]\n    return plan.split(\"\\n\")\n";

fn research(tmp: &Path) -> PathBuf {
    repo(
        tmp,
        &[
            ("research/llm/provider.py", PROVIDER_PY),
            ("research/utils/llm.py", LLM_UTIL_PY),
            ("research/actions/report.py", REPORT_PY),
            ("research/actions/query.py", QUERY_PY),
        ],
    )
}

#[test]
fn each_task_that_reaches_a_helper_through_a_factory_is_its_own_process() {
    let tmp = tempfile::tempdir().unwrap();
    let root = research(tmp.path());
    let file = scan(&root, Vec::new());
    let helper = Some("code:research/utils/llm.py::create_completion".to_string());
    let call = vec!["research/llm/provider.py:14".to_string()];
    assert_eq!(
        processes(&file),
        [
            (
                "code:research/actions/query.py::plan_queries".to_string(),
                helper.clone(),
                call.clone()
            ),
            (
                "code:research/actions/report.py::write_conclusion".to_string(),
                helper.clone(),
                call.clone()
            ),
            (
                "code:research/actions/report.py::write_introduction".to_string(),
                helper.clone(),
                call.clone()
            ),
        ]
    );
    let wrappers: Vec<(String, u32, u32)> = file
        .wrappers
        .iter()
        .map(|w| (w.key.clone(), w.level, w.callers))
        .collect();
    assert_eq!(
        wrappers,
        [(
            "code:research/utils/llm.py::create_completion".to_string(),
            2,
            3
        )]
    );
}

#[test]
fn an_entry_on_a_line_that_reaches_the_helper_is_already_counted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = research(tmp.path());
    let file = scan(
        &root,
        vec![
            entry(
                &root,
                json!({"path": "research/utils/llm.py", "line": 10, "call": "provider.get_reply",
                       "library": "openai", "method": "chat.completions.create",
                       "explains": ["research/llm/provider.py:1"]}),
            ),
            entry(
                &root,
                json!({"path": "research/actions/query.py", "line": 8, "call": "create_completion",
                       "library": "openai", "method": "chat.completions.create",
                       "explains": ["research/actions/query.py:1"]}),
            ),
        ],
    );
    let refused: Vec<(u32, String, Option<String>)> = file
        .additions_rejected
        .iter()
        .map(|r| (r.index, r.code.as_str().to_string(), r.counted.clone()))
        .collect();
    let counted = Some("research/llm/provider.py:14".to_string());
    assert_eq!(
        refused,
        [
            (0, "already_counted".to_string(), counted.clone()),
            (1, "already_counted".to_string(), counted.clone()),
        ]
    );
    let lines: Vec<(String, u32)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line))
        .collect();
    assert_eq!(lines, [("research/llm/provider.py".to_string(), 14)]);
}

/// Provider classes a factory picks by a setting; tasks call the method on what it returned.
const BASE_PY: &str = "class LLMBase:\n    def generate_response(self, messages):\n        raise NotImplementedError\n";
const OPENAI_LLM_PY: &str = "from openai import OpenAI\n\nfrom memkit.llms.base import LLMBase\n\n\nclass OpenAILLM(LLMBase):\n    def __init__(self, config):\n        self.config = config\n        self.client = OpenAI(timeout=30)\n\n    def generate_response(self, messages):\n        response = self.client.chat.completions.create(model=self.config[\"model\"], messages=messages)\n        return response.choices[0].message.content\n";
const ANTHROPIC_LLM_PY: &str = "from anthropic import Anthropic\n\nfrom memkit.llms.base import LLMBase\n\n\nclass AnthropicLLM(LLMBase):\n    def __init__(self, config):\n        self.config = config\n        self.client = Anthropic(timeout=30)\n\n    def generate_response(self, messages):\n        response = self.client.messages.create(model=self.config[\"model\"], max_tokens=512, messages=messages)\n        return response.content[0].text\n";
const FACTORY_PY: &str = "import importlib\n\nPROVIDERS = {\n    \"openai\": \"memkit.llms.openai_llm.OpenAILLM\",\n    \"anthropic\": \"memkit.llms.anthropic_llm.AnthropicLLM\",\n}\n\n\ndef load_class(path):\n    module, name = path.rsplit(\".\", 1)\n    return getattr(importlib.import_module(module), name)\n\n\nclass LlmFactory:\n    @classmethod\n    def create(cls, provider, config):\n        return load_class(PROVIDERS[provider])(config)\n";
const MEMORY_PY: &str = "from memkit.factory import LlmFactory\n\n\nclass Memory:\n    def __init__(self, config):\n        self.llm = LlmFactory.create(config[\"provider\"], config)\n\n    def extract_facts(self, text):\n        return self.llm.generate_response([{\"role\": \"user\", \"content\": \"Facts in: \" + text}])\n\n    def update_memory(self, facts):\n        return self.llm.generate_response([{\"role\": \"user\", \"content\": \"Update with: \" + str(facts)}])\n";
const RERANK_PY: &str = "from memkit.factory import LlmFactory\n\n\nclass LlmReranker:\n    def __init__(self, config):\n        self.llm = LlmFactory.create(\"openai\", config)\n\n    def rerank(self, query, documents):\n        return self.llm.generate_response([{\"role\": \"user\", \"content\": query + \" \" + \" \".join(documents)}])\n";

#[test]
fn each_task_that_calls_what_a_factory_picked_is_its_own_process() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("memkit/llms/base.py", BASE_PY),
            ("memkit/llms/openai_llm.py", OPENAI_LLM_PY),
            ("memkit/llms/anthropic_llm.py", ANTHROPIC_LLM_PY),
            ("memkit/factory.py", FACTORY_PY),
            ("memkit/memory.py", MEMORY_PY),
            ("memkit/rerank.py", RERANK_PY),
        ],
    );
    let file = scan(&root, Vec::new());
    let both = vec![
        "memkit/llms/anthropic_llm.py:12".to_string(),
        "memkit/llms/openai_llm.py:12".to_string(),
    ];
    let found: Vec<(String, Vec<String>)> = processes(&file)
        .into_iter()
        .map(|(key, via, calls)| {
            assert!(via.is_some(), "{key} is not found through its wrapper");
            (key, calls)
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                "code:memkit/memory.py::Memory.extract_facts".to_string(),
                both.clone()
            ),
            (
                "code:memkit/memory.py::Memory.update_memory".to_string(),
                both.clone()
            ),
            (
                "code:memkit/rerank.py::LlmReranker.rerank".to_string(),
                both.clone()
            ),
        ]
    );
}

const PROVIDER_TS: &str = "import OpenAI from \"openai\";\n\nexport class ChatProvider {\n  private client = new OpenAI({ timeout: 30000 });\n\n  async complete(prompt: string) {\n    const r = await this.client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [{ role: \"user\", content: prompt }] });\n    return r.choices[0].message.content;\n  }\n}\n\nexport function makeProvider() {\n  return new ChatProvider();\n}\n";
const AGENT_TS: &str = "import { makeProvider } from \"./llm/provider\";\n\nexport class Agent {\n  private llm = makeProvider();\n\n  async plan(goal: string) {\n    return this.llm.complete(\"Plan: \" + goal);\n  }\n\n  async review(work: string) {\n    return this.llm.complete(\"Review: \" + work);\n  }\n}\n";

#[test]
fn typescript_methods_called_on_what_a_factory_returns_are_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/llm/provider.ts", PROVIDER_TS),
            ("web/agent.ts", AGENT_TS),
        ],
    );
    let file = scan(&root, Vec::new());
    let wrapper = Some("code:web/llm/provider.ts::ChatProvider.complete".to_string());
    let call = vec!["web/llm/provider.ts:7".to_string()];
    assert_eq!(
        processes(&file),
        [
            (
                "code:web/agent.ts::Agent.plan".to_string(),
                wrapper.clone(),
                call.clone()
            ),
            (
                "code:web/agent.ts::Agent.review".to_string(),
                wrapper.clone(),
                call.clone()
            ),
        ]
    );
}
