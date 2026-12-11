//! An OpenAI client pointed at another server through its base URL talks to that server, not to
//! OpenAI: its calls name the provider the address belongs to, a self-hosted server for a local
//! address, or `openai-compatible (base URL from <name>)` when the address comes from a setting.
//! Never plain `openai`.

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
    cledion_scan::scan(root, "bases", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// Each call site's file, library and provider, in file order.
fn providers(file: &ScanFile) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.library.clone(), s.provider.clone()))
        .collect();
    out.sort();
    out
}

fn one(path: &str, library: &str, provider: &str) -> (String, String, String) {
    (path.into(), library.into(), provider.into())
}

/// A Python client of the OpenAI SDK made with `base_url`, called once.
fn py(base: &str) -> String {
    format!(
        "from openai import OpenAI\n\nclient = OpenAI(api_key=\"k\", {base})\n\n\ndef ask(text):\n    return client.chat.completions.create(model=\"m\", messages=[])\n"
    )
}

/// A TypeScript client of the OpenAI SDK made with these options, called once.
fn ts(options: &str) -> String {
    format!(
        "import OpenAI from \"openai\";\n\nconst client = new OpenAI({options});\n\nexport async function ask(text: string) {{\n  return client.chat.completions.create({{ model: \"m\", messages: [] }});\n}}\n"
    )
}

/// mem0's shape: the address is a setting, else an environment variable, else a provider's
/// default; the client is made in `__init__` and called in another method.
const FALLBACK: &str = r#"import os

from openai import OpenAI


class XLLM:
    def __init__(self, config):
        self.config = config
        api_key = self.config.api_key or os.getenv("XAI_API_KEY")
        base_url = self.config.xai_base_url or os.getenv("XAI_API_BASE") or "https://api.x.ai/v1"
        self.client = OpenAI(api_key=api_key, base_url=base_url)

    def generate(self, messages):
        return self.client.chat.completions.create(model=self.config.model, messages=messages)
"#;

/// A local server's address as a parameter's default.
const DEFAULT_PARAM: &str = r#"from openai import OpenAI


class Local:
    def __init__(self, base_url: str = "http://127.0.0.1:8080/v1"):
        self.client = OpenAI(base_url=base_url, api_key="none")

    def ask(self, text):
        return self.client.chat.completions.create(model="local", messages=[])
"#;

/// The address is the constructor's parameter, with no default.
const PARAM: &str = r#"from openai import OpenAI


class Hosted:
    def __init__(self, base_url):
        self.client = OpenAI(base_url=base_url)

    def ask(self, text):
        return self.client.chat.completions.create(model="m", messages=[])
"#;

/// The address is the constructor's parameter, else OpenAI's own address: the caller decides.
const GATEWAY: &str = r#"from openai import OpenAI


class Gateway:
    def __init__(self, base_url=None):
        self.client = OpenAI(base_url=base_url or "https://api.openai.com/v1")

    def ask(self, text):
        return self.client.chat.completions.create(model="m", messages=[])
"#;

/// An address from the environment with a local default, in JavaScript.
const JS_DEFAULT: &str = r#"const { OpenAI: OpenAIApi } = require("openai");

class LMStudioLLM {
  constructor() {
    this.client = new OpenAIApi({
      baseURL: process.env.LMSTUDIO_BASE_PATH ?? "http://localhost:1234/v1",
      apiKey: null,
    });
  }

  async send(messages) {
    return this.client.chat.completions.create({ model: "local-model", messages });
  }
}

module.exports = { LMStudioLLM };
"#;

/// LangChain's OpenAI chat class pointed at a server in the same compose file.
const LANGCHAIN: &str = r#"from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="qwen", base_url="http://vllm:8000/v1", api_key="none")


def ask(text):
    return llm.invoke(text)
"#;

#[test]
fn a_client_pointed_at_another_server_names_that_server() {
    let tmp = tempfile::tempdir().unwrap();
    let groq = py("base_url=\"https://api.groq.com/openai/v1\"");
    let deepseek = py("base_url=\"https://api.deepseek.com\"");
    let lmstudio = py("base_url=\"http://localhost:1234/v1\"");
    let private = py("base_url=\"http://192.168.1.20:8000/v1\"");
    let ollama = py("base_url=\"http://localhost:11434/v1\"");
    let azure = py("base_url=\"https://myres.openai.azure.com/openai/v1/\"");
    let other = py("base_url=\"https://llm.example.test/v1\"");
    let openai = py("base_url=\"https://api.openai.com/v1\"");
    let plain = py("timeout=30");
    let router = ts("{ baseURL: \"https://openrouter.ai/api/v1\", apiKey: \"k\" }");
    let together = ts("{ baseURL: \"https://api.together.xyz/v1\" }");
    let mistral = ts("{ baseURL: \"https://api.mistral.ai/v1\" }");
    let root = repo(
        tmp.path(),
        &[
            ("py/groq.py", groq.as_str()),
            ("py/deepseek.py", deepseek.as_str()),
            ("py/lmstudio.py", lmstudio.as_str()),
            ("py/private.py", private.as_str()),
            ("py/ollama.py", ollama.as_str()),
            ("py/local.py", DEFAULT_PARAM),
            ("py/azure.py", azure.as_str()),
            ("py/other.py", other.as_str()),
            ("py/openai.py", openai.as_str()),
            ("py/plain.py", plain.as_str()),
            ("py/chain.py", LANGCHAIN),
            ("js/router.ts", router.as_str()),
            ("js/together.ts", together.as_str()),
            ("js/mistral.ts", mistral.as_str()),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        providers(&file),
        [
            one("js/mistral.ts", "openai", "mistral"),
            one("js/router.ts", "openai", "openrouter"),
            one("js/together.ts", "openai", "together"),
            one("py/azure.py", "openai", "azure_openai"),
            one("py/chain.py", "langchain", "self-hosted"),
            one("py/deepseek.py", "openai", "deepseek"),
            one("py/groq.py", "openai", "groq"),
            one("py/lmstudio.py", "openai", "self-hosted"),
            one("py/local.py", "openai", "self-hosted"),
            one("py/ollama.py", "openai", "ollama"),
            one("py/openai.py", "openai", "openai"),
            one(
                "py/other.py",
                "openai",
                "openai-compatible (base URL llm.example.test)"
            ),
            one("py/plain.py", "openai", "openai"),
            one("py/private.py", "openai", "self-hosted"),
        ]
    );
}

#[test]
fn an_address_from_a_setting_is_named_never_plain_openai() {
    let tmp = tempfile::tempdir().unwrap();
    let env = py("base_url=os.environ[\"LLM_BASE_URL\"]").replace(
        "from openai import OpenAI\n",
        "import os\n\nfrom openai import OpenAI\n",
    );
    let setting = py("base_url=settings.llm_base_url").replace(
        "from openai import OpenAI\n",
        "from openai import OpenAI\nfrom app.config import settings\n",
    );
    let js_env = ts("{ baseURL: process.env.GENERIC_OPEN_AI_BASE_PATH, apiKey: \"k\" }");
    // A setting with an address written as its default: the setting decides, whatever the
    // default names (OpenAI's own address, a local server's).
    let env_default = py("base_url=os.getenv(\"OPENAI_BASE_URL\", \"https://api.openai.com/v1\")")
        .replace(
            "from openai import OpenAI\n",
            "import os\n\nfrom openai import OpenAI\n",
        );
    let setting_default = py("base_url=settings.llm_base_url or \"http://localhost:11434/v1\"")
        .replace(
            "from openai import OpenAI\n",
            "from openai import OpenAI\nfrom app.config import settings\n",
        );
    let root = repo(
        tmp.path(),
        &[
            ("app/env.py", env.as_str()),
            ("app/env_default.py", env_default.as_str()),
            ("app/gateway.py", GATEWAY),
            ("app/setting.py", setting.as_str()),
            ("app/setting_default.py", setting_default.as_str()),
            ("app/param.py", PARAM),
            ("app/xai.py", FALLBACK),
            ("web/generic.ts", js_env.as_str()),
            ("web/lmstudio.js", JS_DEFAULT),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        providers(&file),
        [
            one(
                "app/env.py",
                "openai",
                "openai-compatible (base URL from LLM_BASE_URL)"
            ),
            one(
                "app/env_default.py",
                "openai",
                "openai-compatible (base URL from OPENAI_BASE_URL)"
            ),
            one(
                "app/gateway.py",
                "openai",
                "openai-compatible (base URL from base_url)"
            ),
            one(
                "app/param.py",
                "openai",
                "openai-compatible (base URL from base_url)"
            ),
            one(
                "app/setting.py",
                "openai",
                "openai-compatible (base URL from settings.llm_base_url)"
            ),
            one(
                "app/setting_default.py",
                "openai",
                "openai-compatible (base URL from settings.llm_base_url)"
            ),
            one(
                "app/xai.py",
                "openai",
                "openai-compatible (base URL from XAI_API_BASE)"
            ),
            one(
                "web/generic.ts",
                "openai",
                "openai-compatible (base URL from GENERIC_OPEN_AI_BASE_PATH)"
            ),
            one(
                "web/lmstudio.js",
                "openai",
                "openai-compatible (base URL from LMSTUDIO_BASE_PATH)"
            ),
        ]
    );
}

/// LangChain's OpenAI class pointed at a local server, in Python.
const CHAIN_LOCAL: &str = r#"from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="qwen", base_url="http://localhost:8000/v1", api_key="none")


def ask(text):
    return llm.invoke(text)
"#;

/// LangChain.js's OpenAI class pointed at another provider through `configuration.baseURL`.
const CHAIN_JS: &str = r#"import { ChatOpenAI } from "@langchain/openai";

const llm = new ChatOpenAI({ model: "m", configuration: { baseURL: "https://api.groq.com/openai/v1" } });

export async function ask(text) {
  return llm.invoke(text);
}
"#;

/// Its calls still go through the `openai` SDK under LangChain, which the OpenAI guides record:
/// the tracer follows the class's own provider, while the call names where its prompts go.
#[test]
fn a_langchain_openai_class_with_a_base_url_keeps_the_openai_guide() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("chain.py", CHAIN_LOCAL),
            ("package.json", r#"{"name": "app", "main": "chain.js"}"#),
            ("chain.js", CHAIN_JS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        providers(&file),
        [
            one("chain.js", "@langchain", "groq"),
            one("chain.py", "langchain", "self-hosted"),
        ]
    );
    let tracer = serde_json::to_value(&file.tracer).unwrap();
    assert_eq!(
        tracer["python"]["libraries"],
        serde_json::json!([{"library": "langchain", "guide": "capture/guides/python-openai.md"}]),
        "{tracer}"
    );
    assert_eq!(
        tracer["node"]["libraries"],
        serde_json::json!([{"library": "@langchain", "guide": "capture/guides/node.md"}]),
        "{tracer}"
    );
    for lang in ["python", "node"] {
        let line = tracer[lang]["line"].as_str().unwrap_or("");
        assert!(!line.contains("No guide covers"), "{lang}: {line}");
    }
}

/// LangChain's OpenAI class pointed at Groq, beside LangChain's own Groq class.
const CHAIN_GROQ: &str = r#"from langchain_groq import ChatGroq
from langchain_openai import ChatOpenAI

pointed = ChatOpenAI(model="llama-3.3-70b-versatile", base_url="https://api.groq.com/openai/v1")
native = ChatGroq(model="llama-3.3-70b-versatile")


def ask(text):
    a = pointed.invoke(text)
    b = native.invoke(text)
    return a, b
"#;

/// Where a base URL meets the rule that prices a call only when the audit prices its provider:
/// the base URL names where the prompts go, and `priced` follows that label, for a framework's
/// class as for the OpenAI SDK's own client. `ChatOpenAI` pointed at Groq is not priced, as
/// `ChatGroq` is not, and keeps the OpenAI guide, which its calls go through.
#[test]
fn a_framework_class_with_a_base_url_is_priced_by_its_label_and_keeps_its_guide() {
    let tmp = tempfile::tempdir().unwrap();
    let sdk = py("base_url=\"https://api.groq.com/openai/v1\"");
    let root = repo(
        tmp.path(),
        &[("app/chain.py", CHAIN_GROQ), ("app/sdk.py", sdk.as_str())],
    );
    let file = scan(&root);
    let mut got: Vec<(String, u32, String, String, bool)> = file
        .call_sites
        .iter()
        .map(|s| {
            (
                s.path.clone(),
                s.line,
                s.library.clone(),
                s.provider.clone(),
                s.priced,
            )
        })
        .collect();
    got.sort();
    let at = |p: &str, l: u32, library: &str, provider: &str, priced: bool| {
        (
            p.to_string(),
            l,
            library.to_string(),
            provider.to_string(),
            priced,
        )
    };
    assert_eq!(
        got,
        [
            at("app/chain.py", 9, "langchain", "groq", false),
            at("app/chain.py", 10, "langchain", "groq", false),
            at("app/sdk.py", 7, "openai", "groq", false),
        ]
    );
    let tracer = serde_json::to_value(&file.tracer).unwrap();
    let libraries = tracer["python"]["libraries"].as_array().unwrap();
    assert!(
        libraries.contains(&serde_json::json!(
            {"library": "langchain", "guide": "capture/guides/python-openai.md"}
        )),
        "{tracer}"
    );
}

/// Six compatible servers' clients in one file, each called in its own function: hosted
/// providers by their address, Ollama by its port, vLLM's address from the environment.
const COMPAT_PY: &str = r#"import os

from openai import OpenAI

together = OpenAI(base_url="https://api.together.xyz/v1", api_key=os.environ["TOGETHER_KEY"], timeout=30)
groq = OpenAI(base_url="https://api.groq.com/openai/v1", api_key=os.environ["GROQ_KEY"], timeout=30)
deepseek = OpenAI(base_url="https://api.deepseek.com", api_key=os.environ["DEEPSEEK_KEY"], timeout=30)
router = OpenAI(base_url="https://openrouter.ai/api/v1", api_key=os.environ["ROUTER_KEY"], timeout=30)
ollama = OpenAI(base_url="http://localhost:11434/v1", api_key="local", timeout=120)
vllm = OpenAI(base_url=os.environ["VLLM_BASE_URL"], api_key="none", timeout=60)


def a(text):
    return together.chat.completions.create(model="m", messages=[])


def b(text):
    return groq.chat.completions.create(model="m", messages=[])


def c(text):
    return deepseek.chat.completions.create(model="m", messages=[])


def d(text):
    return router.chat.completions.create(model="m", messages=[])


def e(text):
    return ollama.chat.completions.create(model="m", messages=[])


def f(text):
    return vllm.chat.completions.create(model="m", messages=[])
"#;

const COMPAT_TS: &str = r#"import OpenAI from "openai";

const groq = new OpenAI({ baseURL: "https://api.groq.com/openai/v1", apiKey: process.env.GROQ_KEY });
const deepseek = new OpenAI({ baseURL: "https://api.deepseek.com/v1", apiKey: process.env.DEEPSEEK_KEY });

export async function fast(text: string) {
  return groq.chat.completions.create({ model: "m", messages: [] });
}

export async function cheap(text: string) {
  return deepseek.chat.completions.create({ model: "m", messages: [] });
}
"#;

#[test]
fn each_compatible_server_in_one_file_names_its_own_provider() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/compat.py", COMPAT_PY), ("web/compat.ts", COMPAT_TS)],
    );
    let file = scan(&root);
    let mut got: Vec<(String, u32, String)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line, s.provider.clone()))
        .collect();
    got.sort();
    let at = |p: &str, l: u32, provider: &str| (p.to_string(), l, provider.to_string());
    assert_eq!(
        got,
        [
            at("app/compat.py", 14, "together"),
            at("app/compat.py", 18, "groq"),
            at("app/compat.py", 22, "deepseek"),
            at("app/compat.py", 26, "openrouter"),
            at("app/compat.py", 30, "ollama"),
            at(
                "app/compat.py",
                34,
                "openai-compatible (base URL from VLLM_BASE_URL)"
            ),
            at("web/compat.ts", 7, "groq"),
            at("web/compat.ts", 11, "deepseek"),
        ]
    );
}
