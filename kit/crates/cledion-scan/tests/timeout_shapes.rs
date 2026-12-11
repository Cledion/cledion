//! A timeout set on the client through a splat the scan cannot read: a dict a method builds
//! (`Anthropic(**self._get_client_params())`), a dict in a name (`Anthropic(**params)`), and a
//! TypeScript spread that adds it only when set. None is flagged `no_timeout`.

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
    cledion_scan::scan(root, "timeouts", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// The client's parameters from a method (the call on line 14).
const BUILT_PY: &str = "from anthropic import Anthropic


class AnthropicCompletion:
    def __init__(self, api_key=None, timeout=None):
        self.api_key = api_key
        self.timeout = timeout
        self.client = Anthropic(**self._get_client_params())

    def _get_client_params(self):
        return {\"api_key\": self.api_key, \"base_url\": None, \"timeout\": self.timeout, \"max_retries\": 2}

    def call(self, messages):
        return self.client.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=messages)
";

/// The client's parameters in a name (line 10).
const NAMED_PY: &str = "from anthropic import Anthropic


class Bot:
    def __init__(self, timeout):
        params = {\"api_key\": None, \"timeout\": timeout}
        self.client = Anthropic(**params)

    def ask(self, text):
        return self.client.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[])
";

/// A spread that adds the timeout when the settings have one (line 11).
const SPREAD_TS: &str = "import OpenAI from \"openai\";

export class OpenAILLM {
  private openai: OpenAI;

  constructor(config: { apiKey?: string; timeout?: number }) {
    this.openai = new OpenAI({ apiKey: config.apiKey, ...(config.timeout != null && { timeout: config.timeout }) });
  }

  async generate(prompt: string) {
    return this.openai.chat.completions.create({ model: \"gpt-4o-mini\", messages: [{ role: \"user\", content: prompt }] });
  }
}
";

#[test]
fn a_timeout_the_clients_splat_may_carry_is_not_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/built.py", BUILT_PY),
            ("app/named.py", NAMED_PY),
            ("web/spread.ts", SPREAD_TS),
        ],
    );
    let file = scan(&root);
    let mut sites: Vec<(String, u32)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line))
        .collect();
    sites.sort();
    let at = |p: &str, l: u32| (p.to_string(), l);
    assert_eq!(
        sites,
        [
            at("app/built.py", 14),
            at("app/named.py", 10),
            at("web/spread.ts", 11)
        ]
    );
    let flagged: Vec<(String, u32)> = file
        .processes
        .iter()
        .flat_map(|p| p.problems.iter())
        .filter(|q| q.kind == ProblemKind::NoTimeout)
        .map(|q| (q.path.clone(), q.line))
        .collect();
    assert_eq!(flagged, Vec::<(String, u32)>::new());
}
