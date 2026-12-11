//! Shapes a client takes on the way to its call: the same client with other options
//! (`with_options`, `copy`), an attribute of `self` that each class sets to its own client, a
//! LangChain pipe whose model makes the call, and a Bedrock client whose service a constant
//! names.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{ProblemKind, ScanFile};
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
    cledion_scan::scan(root, "shapes", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// Each call site's file, line and library, in order.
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

/// The places flagged `no_timeout`.
fn no_timeout(file: &ScanFile) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = file
        .processes
        .iter()
        .flat_map(|p| p.problems.iter())
        .filter(|q| q.kind == ProblemKind::NoTimeout)
        .map(|q| (q.path.clone(), q.line))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The same client with other options: chained, kept in a name, copied, with the raw response,
/// and on `self` (lines 10, 14, 18, 22, 26 and 34).
const OPTIONS_PY: &str = "from anthropic import Anthropic
from openai import OpenAI

client = OpenAI()
claude = Anthropic()
fast = client.with_options(timeout=5.0)


def quick(text):
    return client.with_options(timeout=5.0).chat.completions.create(model=\"gpt-4o-mini\", messages=[])


def careful(text):
    return claude.with_options(max_retries=5, timeout=60.0).messages.create(model=\"claude-haiku-5-5\", max_tokens=200, messages=[])


def kept(text):
    return fast.chat.completions.create(model=\"gpt-4o-mini\", messages=[])


def copied(text):
    return claude.copy(timeout=20.0).messages.create(model=\"claude-haiku-5-5\", max_tokens=200, messages=[])


def raw(text):
    return client.with_options(timeout=5.0).chat.completions.with_raw_response.create(model=\"gpt-4o-mini\", messages=[])


class Assistant:
    def __init__(self):
        self.client = OpenAI()

    def ask(self, text):
        return self.client.with_options(timeout=9.0).chat.completions.create(model=\"gpt-4o-mini\", messages=[])
";

const OPTIONS_TS: &str = "import OpenAI from \"openai\";

export class Writer {
  private openai = new OpenAI();

  async draft(text: string) {
    return this.openai.withOptions({ timeout: 10000 }).chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
  }
}
";

#[test]
fn a_client_with_other_options_is_the_same_client() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/options.py", OPTIONS_PY),
            ("web/options.ts", OPTIONS_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/options.py", 10, "openai"),
            site("app/options.py", 14, "anthropic"),
            site("app/options.py", 18, "openai"),
            site("app/options.py", 22, "anthropic"),
            site("app/options.py", 26, "openai"),
            site("app/options.py", 34, "openai"),
            site("web/options.ts", 7, "openai"),
        ]
    );
}

/// Two classes set the same attribute to different clients (lines 10 and 18).
const CLASSES_PY: &str = "from anthropic import Anthropic
from openai import OpenAI


class Drafter:
    def __init__(self):
        self.llm = OpenAI(timeout=30)

    def draft(self, text):
        return self.llm.chat.completions.create(model=\"gpt-4o-mini\", messages=[])


class Reviewer:
    def __init__(self):
        self.llm = Anthropic(timeout=30)

    def review(self, text):
        return self.llm.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[])
";

/// The same in TypeScript, with class fields (lines 7 and 14).
const CLASSES_TS: &str = "import Anthropic from \"@anthropic-ai/sdk\";
import OpenAI from \"openai\";

class Drafter {
  llm = new OpenAI({ timeout: 30000 });
  draft() {
    return this.llm.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
  }
}

class Reviewer {
  llm = new Anthropic({ timeout: 30000 });
  review() {
    return this.llm.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [] });
  }
}
";

#[test]
fn an_attribute_of_self_is_read_in_its_own_class() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/assist.py", CLASSES_PY), ("web/assist.ts", CLASSES_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/assist.py", 10, "openai"),
            site("app/assist.py", 18, "anthropic"),
            site("web/assist.ts", 7, "openai"),
            site("web/assist.ts", 14, "@anthropic-ai/sdk"),
        ]
    );
}

/// A prompt piped into a model, and on into a parser (lines 12 and 16).
const LCEL_PY: &str = "from langchain_core.output_parsers import StrOutputParser
from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model=\"gpt-4o-mini\", timeout=30)
prompt = ChatPromptTemplate.from_messages([(\"system\", \"Summarize.\"), (\"user\", \"{text}\")])
chain = prompt | llm
parsed = prompt | llm | StrOutputParser()


def summarize(text):
    return chain.invoke({\"text\": text})


def summarize_text(text):
    return parsed.invoke({\"text\": text})
";

#[test]
fn a_langchain_pipe_is_a_call_through_its_model() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/chains.py", LCEL_PY)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/chains.py", 12, "langchain"),
            site("app/chains.py", 16, "langchain"),
        ]
    );
    let providers: Vec<&str> = file
        .call_sites
        .iter()
        .map(|s| s.provider.as_str())
        .collect();
    assert_eq!(providers, ["openai", "openai"]);
    // The model's own timeout holds for the pipe.
    assert_eq!(no_timeout(&file), Vec::<(String, u32)>::new());
}

/// A Bedrock runtime client whose service a module constant names (lines 8 and 12).
const BEDROCK_PY: &str = "import boto3

SERVICE = \"bedrock-runtime\"
bedrock = boto3.client(service_name=SERVICE, region_name=\"eu-west-1\")


def ask(text):
    return bedrock.converse(modelId=\"anthropic.claude-haiku\", messages=[{\"role\": \"user\", \"content\": [{\"text\": text}]}])


def ask_inline(text):
    return boto3.client(SERVICE).converse(modelId=\"anthropic.claude-haiku\", messages=[])
";

#[test]
fn a_bedrock_service_a_constant_names_is_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/bedrock.py", BEDROCK_PY)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/bedrock.py", 8, "boto3"),
            site("app/bedrock.py", 12, "boto3"),
        ]
    );
}
