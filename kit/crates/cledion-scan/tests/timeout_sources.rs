//! `no_timeout` only where the scan can see that no timeout is set. A timeout counts when set
//! through an HTTP client that holds one, LangChain's `default_request_timeout`, google-genai's
//! `http_options` (on the client, or in the call's config), `litellm.request_timeout`, the AWS
//! SDK's `requestHandler`, or a botocore `Config` with a read or connect timeout. `timeout=None`
//! turns the timeout off, and a `Config` holding only retries sets none. A command sent by a
//! client the scan cannot follow has an unknown timeout, never flagged.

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
    cledion_scan::scan(
        root,
        "timeout-sources",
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

/// The lines of one file's call sites.
fn site_lines(file: &ScanFile, path: &str) -> Vec<u32> {
    file.call_sites
        .iter()
        .filter(|s| s.path == path)
        .map(|s| s.line)
        .collect()
}

/// The lines of one file flagged `no_timeout`, once each.
fn no_timeout(file: &ScanFile, path: &str) -> Vec<u32> {
    let mut out: Vec<u32> = file
        .processes
        .iter()
        .flat_map(|p| p.problems.iter())
        .filter(|q| q.kind == ProblemKind::NoTimeout && q.path == path)
        .map(|q| q.line)
        .collect();
    out.sort();
    out.dedup();
    out
}

const CLIENTS_PY: &str = "import httpx
from anthropic import Anthropic
from openai import OpenAI
from langchain_anthropic import ChatAnthropic
from google import genai
from google.genai import types

pooled = OpenAI(http_client=httpx.Client(timeout=20.0))
off = Anthropic(timeout=None)
chat = ChatAnthropic(model=\"claude-haiku-5-5\", default_request_timeout=30)
gclient = genai.Client(http_options=types.HttpOptions(timeout=30000))
plain = genai.Client()


def ask(text):
    a = pooled.chat.completions.create(model=\"gpt-4o-mini\", messages=[])
    b = off.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
    c = chat.invoke(text)
    d = gclient.models.generate_content(model=\"gemini-2.5-flash\", contents=text)
    e = plain.models.generate_content(model=\"gemini-2.5-flash\", contents=text, config=types.GenerateContentConfig(http_options=types.HttpOptions(timeout=9000)))
    return a, b, c, d, e
";

const LITE_PY: &str = "import litellm

litellm.request_timeout = 45


def ask(text):
    return litellm.completion(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])
";

const LITE_PLAIN_PY: &str = "import litellm


def ask(text):
    return litellm.completion(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])
";

const BEDROCK_PY: &str = "import boto3
from botocore.config import Config

retried = boto3.client(\"bedrock-runtime\", config=Config(retries={\"max_attempts\": 3}))
timed = boto3.client(\"bedrock-runtime\", config=Config(read_timeout=30, connect_timeout=5))


def ask(text):
    a = retried.converse(modelId=\"m\", messages=[])
    b = timed.converse(modelId=\"m\", messages=[])
    return a, b
";

const AWS_TS: &str = "import { BedrockRuntimeClient, ConverseCommand } from \"@aws-sdk/client-bedrock-runtime\";
import { GoogleGenAI } from \"@google/genai\";
const bedrock = new BedrockRuntimeClient({ region: \"eu-west-3\", requestHandler: { requestTimeout: 15000 } });
const untimed = new BedrockRuntimeClient({ region: \"eu-west-3\" });
const ai = new GoogleGenAI({ httpOptions: { timeout: 20000 } });
const plain = new GoogleGenAI({});
export async function ask(text: string, other: BedrockRuntimeClient) {
  const a = await bedrock.send(new ConverseCommand({ modelId: \"m\", messages: [] }));
  const b = await untimed.send(new ConverseCommand({ modelId: \"m\", messages: [] }));
  const c = await other.send(new ConverseCommand({ modelId: \"m\", messages: [] }));
  const d = await ai.models.generateContent({ model: \"gemini-2.5-flash\", contents: text });
  const e = await plain.models.generateContent({ model: \"gemini-2.5-flash\", contents: text, config: { httpOptions: { timeout: 9000 } } });
  return [a, b, c, d, e];
}
";

#[test]
fn a_timeout_set_on_an_http_client_an_option_or_a_setting_is_not_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/clients.py", CLIENTS_PY),
            ("app/lite.py", LITE_PY),
            ("app/lite_plain.py", LITE_PLAIN_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(site_lines(&file, "app/clients.py"), [16, 17, 18, 19, 20]);
    // `timeout=None` turns the client's timeout off.
    assert_eq!(no_timeout(&file, "app/clients.py"), [17]);
    let off = file
        .call_sites
        .iter()
        .find(|s| s.path == "app/clients.py" && s.line == 17)
        .unwrap();
    assert!(!off.facts.timeout_set && !off.facts.timeout_may_be_set);
    assert_eq!(site_lines(&file, "app/lite.py"), [7]);
    assert!(no_timeout(&file, "app/lite.py").is_empty());
    assert_eq!(no_timeout(&file, "app/lite_plain.py"), [5]);
}

#[test]
fn bedrock_timeouts_are_read_from_the_config_and_the_request_handler() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/bedrock.py", BEDROCK_PY), ("web/aws.ts", AWS_TS)],
    );
    let file = scan(&root);
    // A `Config` holding only retries sets no timeout.
    assert_eq!(site_lines(&file, "app/bedrock.py"), [9, 10]);
    assert_eq!(no_timeout(&file, "app/bedrock.py"), [9]);
    // The client without a request handler is flagged; the one passed in is unknown.
    assert_eq!(site_lines(&file, "web/aws.ts"), [8, 9, 10, 11, 12]);
    assert_eq!(no_timeout(&file, "web/aws.ts"), [9]);
    let passed = file
        .call_sites
        .iter()
        .find(|s| s.path == "web/aws.ts" && s.line == 10)
        .unwrap();
    assert!(passed.facts.timeout_may_be_set);
}

const CFG_PY: &str = "from botocore.config import Config

BOTO_CONFIG = Config(read_timeout=30)


def make_config():
    return Config(read_timeout=30)
";

const FAR_PY: &str = "import boto3

from app.cfg import BOTO_CONFIG, make_config

imported = boto3.client(\"bedrock-runtime\", config=BOTO_CONFIG)
made = boto3.client(\"bedrock-runtime\", config=make_config())


def ask(text):
    a = imported.converse(modelId=\"m\", messages=[])
    b = made.converse(modelId=\"m\", messages=[])
    return a, b
";

const SHARED_PY: &str = "import boto3

from app.cfg import BOTO_CONFIG

client = boto3.client(\"bedrock-runtime\", config=BOTO_CONFIG)
";

const USE_PY: &str = "from app.shared import client


def ask(text):
    return client.converse(modelId=\"m\", messages=[])
";

#[test]
fn a_config_the_scan_cannot_read_may_set_the_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/__init__.py", ""),
            ("app/cfg.py", CFG_PY),
            ("app/far.py", FAR_PY),
            ("app/shared.py", SHARED_PY),
            ("app/use.py", USE_PY),
        ],
    );
    let file = scan(&root);
    // A `Config` imported from another module, or made by a function, is not read: it may set
    // the timeout, so no `no_timeout` is listed; nor for a client made with one elsewhere.
    assert_eq!(site_lines(&file, "app/far.py"), [10, 11]);
    assert!(no_timeout(&file, "app/far.py").is_empty());
    assert_eq!(site_lines(&file, "app/use.py"), [5]);
    assert!(no_timeout(&file, "app/use.py").is_empty());
    for s in file
        .call_sites
        .iter()
        .filter(|s| s.path == "app/far.py" || s.path == "app/use.py")
    {
        assert!(s.facts.timeout_may_be_set, "{}:{}", s.path, s.line);
    }
}
