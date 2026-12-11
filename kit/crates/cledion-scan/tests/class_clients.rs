//! Where a class keeps its client, so the calls on it are the SDK's: a TypeScript constructor's
//! parameter property, a Python field annotated with the SDK's client class (a pydantic model, a
//! dataclass, a plain class), a property or cached property that returns a client, and a class
//! attribute read through `cls`, `self` or the class's name. And the safety net: a file whose
//! only import of an AI library brings in types only keeps a lead of that library.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{LeadState, ProblemKind, ScanFile};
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
    cledion_scan::scan(root, "classes", "2026-12-11T00:00:00Z".into(), &opts, &cx)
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

/// Each lead's file, line, library and state, in order.
fn leads(file: &ScanFile) -> Vec<(String, u32, String, LeadState)> {
    let mut out: Vec<(String, u32, String, LeadState)> = file
        .leads
        .iter()
        .map(|l| (l.path.clone(), l.line, l.library.clone(), l.state))
        .collect();
    out.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    out
}

fn lead(
    path: &str,
    line: u32,
    library: &str,
    state: LeadState,
) -> (String, u32, String, LeadState) {
    (path.into(), line, library.into(), state)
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

/// A service whose OpenAI client is injected through its constructor's parameter property: a
/// call on it (line 11), and one through `withOptions` with a timeout (line 16). The port's call
/// (line 21) is no model call.
const SERVICE_TS: &str = r#"import OpenAI from "openai";

export interface LlmPort {
  generate(prompt: string): Promise<string>;
}

export class SummaryService {
  constructor(private readonly openai: OpenAI, private readonly llm: LlmPort) {}

  async summarise(text: string): Promise<string> {
    const r = await this.openai.chat.completions.create({ model: "gpt-5.6-luna", messages: [{ role: "user", content: text }] });
    return r.choices[0].message.content ?? "";
  }

  async quick(text: string): Promise<string> {
    const r = await this.openai.withOptions({ timeout: 4000 }).chat.completions.create({ model: "gpt-5.6-luna", messages: [{ role: "user", content: text }] });
    return r.choices[0].message.content ?? "";
  }

  async viaPort(text: string): Promise<string> {
    return this.llm.generate(text);
  }
}
"#;

/// An adapter whose parameter property defaults to a client made with no timeout (line 8).
const ADAPTER_TS: &str = r#"import Anthropic from "@anthropic-ai/sdk";
import type { LlmPort } from "../summary.service";

export class AnthropicAdapter implements LlmPort {
  constructor(private readonly client: Anthropic = new Anthropic({ maxRetries: 1 })) {}

  async generate(prompt: string): Promise<string> {
    const m = await this.client.messages.create({ model: "claude-haiku-5-5", max_tokens: 300, messages: [{ role: "user", content: prompt }] });
    return m.content[0].type === "text" ? m.content[0].text : "";
  }
}
"#;

/// A field declared with the client's type, set by a container (line 7).
const INJECTED_TS: &str = r#"import OpenAI from "openai";

export class Injected {
  private readonly client!: OpenAI;

  async embed(text: string) {
    return this.client.embeddings.create({ model: "text-embedding-3-small", input: text });
  }
}
"#;

/// Where the injected client is made, with a timeout: no call here.
const MAIN_TS: &str = r#"import OpenAI from "openai";
import { AnthropicAdapter } from "./adapters/anthropic.adapter";
import { SummaryService } from "./summary.service";

const service = new SummaryService(new OpenAI({ timeout: 20000 }), new AnthropicAdapter());
service.summarise(process.argv[2] ?? "").then(console.log);
"#;

#[test]
fn a_typescript_constructor_parameter_property_is_its_client() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "svc", "main": "dist/main.js", "scripts": {"build": "tsc", "start": "node dist/main.js"}, "dependencies": {"@anthropic-ai/sdk": "^0.140.0", "openai": "^7.2.0"}}"#,
            ),
            ("src/summary.service.ts", SERVICE_TS),
            ("src/adapters/anthropic.adapter.ts", ADAPTER_TS),
            ("src/injected.ts", INJECTED_TS),
            ("src/main.ts", MAIN_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("src/adapters/anthropic.adapter.ts", 8, "@anthropic-ai/sdk"),
            site("src/injected.ts", 7, "openai"),
            site("src/summary.service.ts", 11, "openai"),
            site("src/summary.service.ts", 16, "openai"),
        ],
        "{:?}",
        file.call_sites
    );
    // The default client has no timeout; the injected ones may have one, set where they are
    // made; `withOptions` sets one.
    assert_eq!(
        no_timeout(&file),
        [("src/adapters/anthropic.adapter.ts".to_string(), 8)]
    );
    // The import used only in the parameter's type keeps its lead, explained by the calls.
    assert_eq!(
        leads(&file),
        [
            lead(
                "src/adapters/anthropic.adapter.ts",
                1,
                "@anthropic-ai/sdk",
                LeadState::ExplainedByScan
            ),
            lead("src/injected.ts", 1, "openai", LeadState::ExplainedByScan),
            lead("src/main.ts", 1, "openai", LeadState::NotExplained),
            lead(
                "src/summary.service.ts",
                1,
                "openai",
                LeadState::ExplainedByScan
            ),
        ]
    );
}

/// A pydantic model whose field is typed with the SDK's async client (lines 10 and 13).
const HANDLER_PY: &str = r#"from openai import AsyncOpenAI
from pydantic import BaseModel, ConfigDict


class Handler(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)
    client: AsyncOpenAI

    async def send(self, text: str) -> object:
        return await self.client.chat.completions.create(model="gpt-5.6-luna", messages=[{"role": "user", "content": text}], timeout=5)

    async def embed(self, text: str) -> object:
        return await self.client.embeddings.create(model="text-embedding-3-small", input=text)
"#;

/// A dataclass whose field is typed with the SDK's client (line 11).
const DHANDLER_PY: &str = r#"from dataclasses import dataclass

from openai import OpenAI


@dataclass
class DHandler:
    client: OpenAI

    def send(self, text: str) -> object:
        return self.client.chat.completions.create(model="gpt-5.6-luna", messages=[{"role": "user", "content": text}])
"#;

/// An optional field with a pydantic default (line 9).
const CHAT_PY: &str = r#"from anthropic import AsyncAnthropic
from pydantic import BaseModel, Field


class Chat(BaseModel):
    async_client: AsyncAnthropic | None = Field(default=None)

    async def reply(self, text: str) -> object:
        return await self.async_client.messages.create(model="claude-haiku-5-5", max_tokens=100, messages=[{"role": "user", "content": text}])
"#;

/// A plain class that declares its field's type and sets it from an untyped parameter (line 11).
const PLAIN_PY: &str = r#"from anthropic import Anthropic


class Plain:
    client: Anthropic

    def __init__(self, client) -> None:
        self.client = client

    def send(self, text: str) -> object:
        return self.client.messages.create(model="claude-haiku-5-5", max_tokens=100, messages=[{"role": "user", "content": text}], timeout=5)
"#;

/// An object of another module's class carries the client: the scan cannot tell, so the file's
/// one import of the library, of types only, stays a lead to read.
const THREAD_PY: &str = r#"from openai.types.responses import Response


async def run(agent, text: str) -> Response:
    return await agent.client.responses.create(model="gpt-5.6-luna", input=text)
"#;

#[test]
fn a_python_field_annotated_with_a_client_class_is_its_client() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/__init__.py", ""),
            ("app/handler.py", HANDLER_PY),
            ("app/dhandler.py", DHANDLER_PY),
            ("app/chat.py", CHAT_PY),
            ("app/plain.py", PLAIN_PY),
            ("app/thread.py", THREAD_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/chat.py", 9, "anthropic"),
            site("app/dhandler.py", 11, "openai"),
            site("app/handler.py", 10, "openai"),
            site("app/handler.py", 13, "openai"),
            site("app/plain.py", 11, "anthropic"),
        ],
        "{:?}",
        file.call_sites
    );
    assert_eq!(
        leads(&file),
        [
            lead("app/chat.py", 1, "anthropic", LeadState::ExplainedByScan),
            lead("app/dhandler.py", 3, "openai", LeadState::ExplainedByScan),
            lead("app/handler.py", 1, "openai", LeadState::ExplainedByScan),
            lead("app/plain.py", 1, "anthropic", LeadState::ExplainedByScan),
            lead("app/thread.py", 1, "openai", LeadState::NotExplained),
        ]
    );
}

/// A cached property (line 15) and a property (line 24) that return a client, and a class
/// attribute read through `cls` (line 32), `self` (line 35) and the class's name (line 39).
const PROPS_PY: &str = r#"from functools import cached_property

from anthropic import Anthropic
from openai import OpenAI

MSG = [{"role": "user", "content": "hi"}]


class Judge:
    @cached_property
    def client(self) -> Anthropic:
        return Anthropic()

    def score(self) -> object:
        return self.client.messages.create(model="claude-haiku-5-5", max_tokens=5, messages=MSG)


class Judge2:
    @property
    def client(self):
        return Anthropic(timeout=5)

    def score(self) -> object:
        return self.client.messages.create(model="claude-haiku-5-5", max_tokens=5, messages=MSG)


class Pool:
    _shared = OpenAI(timeout=5)

    @classmethod
    def ping(cls) -> object:
        return cls._shared.chat.completions.create(model="gpt-5.6-luna", messages=MSG)

    def ping2(self) -> object:
        return self._shared.chat.completions.create(model="gpt-5.6-luna", messages=MSG)

    @staticmethod
    def ping3() -> object:
        return Pool._shared.chat.completions.create(model="gpt-5.6-luna", messages=MSG)
"#;

/// A getter that returns a client (line 9), and a static field read through the class's name
/// (line 17).
const PROPS_TS: &str = r#"import OpenAI from "openai";

export class Lazy {
  get client() {
    return new OpenAI({ timeout: 5000 });
  }

  async go(text: string) {
    return this.client.chat.completions.create({ model: "gpt-5.6-luna", messages: [{ role: "user", content: text }] });
  }
}

export class Shared {
  static shared = new OpenAI();

  static async go(text: string) {
    return Shared.shared.chat.completions.create({ model: "gpt-5.6-luna", messages: [{ role: "user", content: text }] });
  }
}
"#;

#[test]
fn a_client_from_a_property_or_a_class_attribute_is_its_client() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/props.py", PROPS_PY), ("web/props.ts", PROPS_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/props.py", 15, "anthropic"),
            site("app/props.py", 24, "anthropic"),
            site("app/props.py", 32, "openai"),
            site("app/props.py", 35, "openai"),
            site("app/props.py", 39, "openai"),
            site("web/props.ts", 9, "openai"),
            site("web/props.ts", 17, "openai"),
        ],
        "{:?}",
        file.call_sites
    );
    // Each client's own constructor says whether it has a timeout.
    assert_eq!(
        no_timeout(&file),
        [
            ("app/props.py".to_string(), 15),
            ("web/props.ts".to_string(), 17)
        ]
    );
}

/// A class that declares an Anthropic client (line 10), and a Twilio class whose client its base
/// sets in another module (line 15): that `messages.create` is no Anthropic call.
const NOTIFY_PY: &str = r#"from anthropic import Anthropic

from app.twilio_base import TwilioBase


class Assistant:
    client: Anthropic

    def reply(self, text: str) -> object:
        return self.client.messages.create(model="claude-haiku-5-5", max_tokens=100, messages=[{"role": "user", "content": text}])


class Sms(TwilioBase):
    def send(self, to: str, text: str) -> object:
        return self.client.messages.create(to=to, from_="+15550100", body=text)
"#;

/// The same in TypeScript, the client a constructor's parameter property (lines 8 and 14).
const NOTIFY_TS: &str = r#"import Anthropic from "@anthropic-ai/sdk";
import { TwilioBase } from "./twilio-base";

export class Assistant {
  constructor(private readonly client: Anthropic) {}

  async reply(text: string) {
    return this.client.messages.create({ model: "claude-haiku-5-5", max_tokens: 100, messages: [{ role: "user", content: text }] });
  }
}

export class Sms extends TwilioBase {
  async send(to: string, text: string) {
    return this.client.messages.create({ to, from: "+15550100", body: text });
  }
}
"#;

/// A cached property's client in one class (line 14), and a store whose client its base sets
/// (line 19).
const PROPS2_PY: &str = r#"from functools import cached_property

from openai import OpenAI

from app.store_base import StoreBase


class Llm:
    @cached_property
    def client(self) -> OpenAI:
        return OpenAI(timeout=5)

    def embed(self, text: str) -> object:
        return self.client.embeddings.create(model="text-embedding-3-small", input=text)


class Store(StoreBase):
    def put(self, text: str) -> object:
        return self.client.embeddings.create(index="notes", document=text)
"#;

/// A class attribute's client in one class (line 10), and a store's (line 15).
const ATTR_PY: &str = r#"from openai import OpenAI

from app.store_base import StoreBase


class Llm:
    client = OpenAI(timeout=5)

    def embed(self, text: str) -> object:
        return self.client.embeddings.create(model="text-embedding-3-small", input=text)


class Store(StoreBase):
    def put(self, text: str) -> object:
        return self.client.embeddings.create(index="notes", document=text)
"#;

/// A client set in one class's `__init__` (line 11), and a Twilio class's own (line 16).
const INIT_PY: &str = r#"from anthropic import Anthropic

from app.twilio_base import TwilioBase


class Assistant:
    def __init__(self) -> None:
        self.client = Anthropic(timeout=10)

    def reply(self, text: str) -> object:
        return self.client.messages.create(model="claude-haiku-5-5", max_tokens=100, messages=[{"role": "user", "content": text}])


class Sms(TwilioBase):
    def send(self, to: str, text: str) -> object:
        return self.client.messages.create(to=to, from_="+15550100", body=text)
"#;

/// A base class of the same file declares the client, and its subclass's subclass calls it
/// (line 14).
const INHERIT_PY: &str = r#"from anthropic import Anthropic


class Base:
    client: Anthropic


class Middle(Base):
    pass


class Reviewer(Middle):
    def review(self, text: str) -> object:
        return self.client.messages.create(model="claude-haiku-5-5", max_tokens=100, messages=[{"role": "user", "content": text}], timeout=5)
"#;

/// A class with no client of its own takes none from an unrelated class of its file: the decoys
/// (a Twilio `messages.create`, a store's `embeddings.create`) stay no calls, whether the
/// other class declares its client, makes it in a property, a class attribute or its
/// `__init__`. A base class of the same file still gives its client to its subclasses.
#[test]
fn a_class_takes_no_client_from_a_class_it_does_not_name_as_a_base() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/__init__.py", ""),
            ("app/notify.py", NOTIFY_PY),
            ("app/props2.py", PROPS2_PY),
            ("app/attr.py", ATTR_PY),
            ("app/init.py", INIT_PY),
            ("app/inherit.py", INHERIT_PY),
            ("src/notify.ts", NOTIFY_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/attr.py", 10, "openai"),
            site("app/inherit.py", 14, "anthropic"),
            site("app/init.py", 11, "anthropic"),
            site("app/notify.py", 10, "anthropic"),
            site("app/props2.py", 14, "openai"),
            site("src/notify.ts", 8, "@anthropic-ai/sdk"),
        ],
        "{:?}",
        file.call_sites
    );
}

#[test]
fn a_file_whose_only_import_of_a_library_is_for_types_keeps_a_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/types_only.py",
                "from openai import AsyncOpenAI\n\n\ndef register(registry, client: AsyncOpenAI) -> None:\n    registry.add(client)\n",
            ),
            (
                "app/checking.py",
                "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    from anthropic import Anthropic\n\n\ndef keep(store, client: \"Anthropic\") -> None:\n    store.append(client)\n",
            ),
            (
                "app/both.py",
                "import openai\nfrom openai.types.chat import ChatCompletion\n\n\ndef text(reply: ChatCompletion) -> str:\n    return reply.choices[0].message.content or \"\"\n\n\ndef is_rate_limit(e: Exception) -> bool:\n    return isinstance(e, openai.RateLimitError)\n",
            ),
            (
                "web/types.ts",
                "import type OpenAI from \"openai\";\n\nexport function model(client: OpenAI): string {\n  return \"gpt-5.6-luna\";\n}\n",
            ),
        ],
    );
    let file = scan(&root);
    assert_eq!(sites(&file), [], "{:?}", file.call_sites);
    // One lead a file and library: the import of types only when it is the file's only one, else
    // the other import.
    assert_eq!(
        leads(&file),
        [
            lead("app/both.py", 1, "openai", LeadState::NotExplained),
            lead("app/checking.py", 4, "anthropic", LeadState::NotExplained),
            lead("app/types_only.py", 1, "openai", LeadState::NotExplained),
            lead("web/types.ts", 1, "openai", LeadState::NotExplained),
        ]
    );
}
