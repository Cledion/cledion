//! An import that brings in types only makes no lead of its own beside another import of its
//! library: TypeScript's `import type` and `{ type X }`, Python's imports under `if
//! TYPE_CHECKING:` and from modules of types, and imports whose names are used only in type
//! annotations. A name used as a value keeps its lead. The safety net: a file whose only imports
//! of a library are of types keeps a lead of it, at the first, since a client typed by it may be
//! called there in a shape the scan does not follow.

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
    cledion_scan::scan(
        root,
        "type-imports",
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

/// One file's leads: line, library and state.
fn leads(file: &ScanFile, path: &str) -> Vec<(u32, String, String)> {
    let v = serde_json::to_value(&file.leads).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .filter(|l| l["path"] == path)
        .map(|l| {
            (
                l["line"].as_u64().unwrap() as u32,
                l["library"].as_str().unwrap().to_string(),
                l["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn l(line: u32, library: &str, state: &str) -> (u32, String, String) {
    (line, library.into(), state.into())
}

const CHAT_TS: &str = "import type { UIMessage } from \"ai\";
import { type CoreMessage, type LanguageModel } from \"ai\";
import { generateText } from \"ai\";
import type OpenAI from \"openai\";
import { ChatCompletionMessageParam } from \"openai/resources/chat/completions\";
import Anthropic from \"@anthropic-ai/sdk\";
import * as Types from \"@google/genai\";

export function build(messages: ChatCompletionMessageParam[], m: UIMessage, o: OpenAI): CoreMessage[] {
  return [];
}

export async function run(model: LanguageModel, client: Anthropic, c: Types.Content, t: typeof Types) {
  return generateText({ model, prompt: \"hi\" });
}
";

const CLIENT_TS: &str = "import OpenAI from \"openai\";
import type { ChatCompletion } from \"openai/resources/chat/completions\";
import { Mistral } from \"@mistralai/mistralai\";

export const client = new OpenAI();
export type Reply = ChatCompletion;
export class Holder implements Mistral {}
export const make = () => new Mistral();
";

#[test]
fn a_typescript_import_of_types_only_is_a_lead_only_as_its_librarys_one_import() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("web/chat.ts", CHAT_TS), ("web/client.ts", CLIENT_TS)],
    );
    let file = scan(&root);
    // `ai`'s imports of types sit beside its value import (line 3): one lead. Each other library
    // is imported for types only: one lead each, at its first import.
    assert_eq!(
        leads(&file, "web/chat.ts"),
        [
            l(3, "ai", "explained_by_scan"),
            l(4, "openai", "not_explained"),
            l(6, "@anthropic-ai/sdk", "not_explained"),
            l(7, "@google/genai", "not_explained"),
        ]
    );
    assert_eq!(
        leads(&file, "web/client.ts"),
        [
            l(1, "openai", "not_explained"),
            l(3, "@mistralai/mistralai", "not_explained"),
        ]
    );
}

const HANDLER_PY: &str = "from typing import TYPE_CHECKING

from openai import AsyncOpenAI
from openai.types.chat import ChatCompletion
from openai.lib.azure import AsyncAzureADTokenProvider
from google.genai import types

if TYPE_CHECKING:
    from anthropic import AsyncAnthropic
else:
    AsyncAnthropic = None


class Handler:
    def __init__(self, client: AsyncOpenAI, token: AsyncAzureADTokenProvider | None = None):
        self.client = client
        self.token = token

    async def done(self, reply: ChatCompletion) -> str:
        return reply.choices[0].message.content

    def other(self, a: \"AsyncAnthropic\") -> types.GenerateContentConfig:
        return types.GenerateContentConfig(temperature=0)
";

const ERRORS_PY: &str = "import openai
from openai import OpenAI
from anthropic import Anthropic


def safe(client: OpenAI, text):
    try:
        return client.moderations.create(input=text)
    except openai.APIError:
        return None


def make() -> Anthropic:
    return Anthropic()
";

const RUNTIME_PY: &str = "import typing

if not typing.TYPE_CHECKING:
    from groq import Groq
";

#[test]
fn a_python_import_of_types_only_is_a_lead_only_as_its_librarys_one_import() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/handler.py", HANDLER_PY),
            ("app/errors.py", ERRORS_PY),
            ("app/runtime.py", RUNTIME_PY),
        ],
    );
    let file = scan(&root);
    // Three imports of openai, all of types: one lead, at the first; google-genai's `types` and
    // the import under `if TYPE_CHECKING:` are their libraries' only imports.
    assert_eq!(
        leads(&file, "app/handler.py"),
        [
            l(3, "openai", "not_explained"),
            l(6, "google-genai", "not_explained"),
            l(9, "anthropic", "not_explained"),
        ]
    );
    assert_eq!(
        leads(&file, "app/errors.py"),
        [
            l(1, "openai", "explained_by_scan"),
            l(3, "anthropic", "not_explained"),
        ]
    );
    // Only the body of `if TYPE_CHECKING:` is for types; `if not TYPE_CHECKING:` runs.
    assert_eq!(
        leads(&file, "app/runtime.py"),
        [l(4, "groq", "not_explained")]
    );
}
