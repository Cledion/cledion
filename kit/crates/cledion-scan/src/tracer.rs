//! The tracer step: how to start each process so its AI calls are recorded, with no line added
//! to the app's code. The advice follows the libraries each language uses: it names a guide of
//! the kit's repository only for a library that guide covers, and names each library no guide
//! covers. It names the start files the scan can see, and what to check by hand.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::model::{
    TracerCheck, TracerEntry, TracerGap, TracerGapKind, TracerLibrary, TracerStart,
};
use crate::walk::{read_text, Lang};

pub const PYTHON_OPENAI_GUIDE: &str = "capture/guides/python-openai.md";
pub const ANTHROPIC_GUIDE: &str = "capture/guides/anthropic.md";
pub const CLOUDS_GUIDE: &str = "capture/guides/clouds.md";
pub const NODE_GUIDE: &str = "capture/guides/node.md";
pub const LITELLM_GUIDE: &str = "capture/guides/litellm.md";
pub const GOOGLE_GENAI_GUIDE: &str = "capture/guides/google-genai.md";
pub const BEDROCK_GUIDE: &str = "capture/guides/bedrock.md";
/// Ollama's and Cohere's guide, for Python's `ollama` and `cohere` SDKs. The reader reads the
/// spans it records by their `llm.request.type`.
pub const OPENLLMETRY_GUIDE: &str = "capture/guides/openllmetry.md";

/// The kit's preload for Node, in its CommonJS and its ES-module form.
pub const NODE_PRELOAD: &str = "capture/node/preload.cjs";
pub const NODE_PRELOAD_MODULE: &str = "capture/node/preload.mjs";

pub const PYTHON_LAUNCHER: &str = "opentelemetry-instrument";
pub const NODE_LAUNCHER: &str = "--require <kit>/capture/node/preload.cjs";

/// Every guide the scan names, with the launcher it starts the app under: none for the cloud
/// providers' own logging, which needs no launcher.
pub const GUIDES: [(&str, Option<&str>); 8] = [
    (PYTHON_OPENAI_GUIDE, Some(PYTHON_LAUNCHER)),
    (ANTHROPIC_GUIDE, Some(PYTHON_LAUNCHER)),
    (LITELLM_GUIDE, Some(PYTHON_LAUNCHER)),
    (GOOGLE_GENAI_GUIDE, Some(PYTHON_LAUNCHER)),
    (BEDROCK_GUIDE, Some(PYTHON_LAUNCHER)),
    (OPENLLMETRY_GUIDE, Some(PYTHON_LAUNCHER)),
    (NODE_GUIDE, Some(NODE_LAUNCHER)),
    (CLOUDS_GUIDE, None),
];

/// litellm beside the `openai` SDK: the litellm guide's instrumentation of the SDK, not the OpenAI
/// guide's, or each call through litellm's `openai/` and `azure/` routes is recorded twice, as
/// two spans. What the reader then makes of the pair is the reader's: the sentence says what is
/// written.
pub const INSTEAD_OF: &str = "Beside litellm, record the openai SDK's own calls with \
    OpenLLMetry's opentelemetry-instrumentation-openai, installed instead of the OpenAI guide's \
    opentelemetry-instrumentation-genai-openai: with both, each call through litellm's openai/ and \
    azure/ routes is recorded twice (two spans for one call).";

/// How a Python process starts under the launcher. It names no file, so it reads the same with
/// one start file, several, or none.
pub const PYTHON_START: &str = "No code change: put opentelemetry-instrument in front of the \
    command that starts each process. That command runs the program that loads the code, not \
    the file itself: python for a script, and for a web app its server, such as uvicorn or \
    gunicorn.";
/// How a Node process starts under the kit's preload.
pub const NODE_START: &str = "No code change: start each process with node --require \
    <kit>/capture/node/preload.cjs in front of the file it runs, where <kit> is a copy of the \
    kit's repository; for TypeScript, that is the built JavaScript.";
/// An app written as ES modules: the preload's ES-module form, which loads the same file. The
/// `--require` form records it too: the preload registers the hook for ES modules itself.
pub const NODE_MODULE: &str = "For an ES-module app, start it with node --import \
    <kit>/capture/node/preload.mjs, or with the command above: both record it.";
/// An app started with tsx: the preload goes in through `NODE_OPTIONS`.
pub const NODE_TSX: &str = "For an app started with tsx, put the preload in NODE_OPTIONS instead: \
    NODE_OPTIONS=\"--require <kit>/capture/node/preload.cjs\" in front of its start command.";
/// A Next.js app has no start file: `instrumentation.ts` loads the preload, and Next.js must leave
/// `openai` out of its bundle, or the instrumentation never sees it.
pub const NODE_NEXT: &str = "For a Next.js app, load the preload from instrumentation.ts with \
    CLEDION_PRELOAD set to <kit>/capture/node/preload.cjs, and add serverExternalPackages: \
    ['openai'] to next.config.js, as the Node guide shows: Next.js bundles openai otherwise, and \
    its calls are not recorded.";
/// The AI SDK records itself through its own package, from its version 7.
pub const NODE_AI: &str = "The AI SDK is recorded from ai 7 on, with @ai-sdk/otel installed \
    beside it.";
/// The Anthropic SDK traces itself, from its release 0.134.0: the preload adds nothing for it.
pub const NODE_ANTHROPIC: &str = "The Anthropic SDK is recorded from 0.134.0 on, the first \
    release that traces itself: an older one records nothing, so upgrade it.";
/// LangChain.js has no instrumentation of its own in the preload.
pub const NODE_LANGCHAIN: &str = "LangChain.js is recorded through the openai or Anthropic SDK \
    under it (the Anthropic SDK from 0.134.0 on).";
/// `process.exit()` does not wait for what the preload has yet to send.
pub const NODE_EXIT: &str = "A process that calls process.exit() less than half a second after \
    a call loses that call: process.exit() does not wait for the preload to send it.";
/// The tracing an app may already have, found by what its code imports or sets: what a sentence
/// calls it, and the kit's source kind that reads it.
pub fn existing_tracing(tool: &str) -> Option<(&'static str, &'static str)> {
    Some(match tool {
        "langfuse" => ("Langfuse", "kind \"langfuse\""),
        "langsmith" => ("LangSmith", "kind \"langsmith\""),
        "@vercel/otel" => (
            "an OpenTelemetry backend, through @vercel/otel",
            "kind \"otel\", for OTLP JSON files",
        ),
        "@opentelemetry/sdk-node" => (
            "an OpenTelemetry backend, through @opentelemetry/sdk-node",
            "kind \"otel\", for OTLP JSON files",
        ),
        _ => return None,
    })
}
/// LangChain in Python: recorded through the SDK under each class, with that SDK's limits.
pub const PYTHON_LANGCHAIN: &str = "LangChain is recorded through the SDK under each class it \
    uses, as that SDK's guide says; a streamed ChatAnthropic call has no output content.";
/// boto3's second route: the botocore instrumentation under the launcher.
pub const BEDROCK_ROUTE: &str = "Or record boto3's calls under the launcher, with the botocore \
    instrumentation, as capture/guides/bedrock.md says: use one of the two routes, not both, or \
    each call is read twice.";
/// When every AI call found runs in the browser.
pub const ALL_BROWSER: &str = "Every AI call found here runs in the browser, where the guides \
    cannot record it: no tracer on the server sees a call made from the browser.";
/// When no library the language uses has a guide, and none is named either (only addresses).
pub const NO_GUIDE: &str = "No guide in the kit's repository records these calls yet.";

const MAX_CANDIDATES: usize = 3;
/// The most processes the Procfiles of one repository give.
const MAX_STARTS: usize = 20;
/// Build folders: a start file there that the repository does not hold is build output.
const BUILD_FOLDERS: [&str; 2] = ["dist", "build"];
const SOURCE_EXTENSIONS: [&str; 8] = [".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".jsx", ".tsx"];
/// Node's and its launchers' options whose operand is a module to load, not the file run:
/// `node --import ./setup.mjs --import tsx run.ts` runs `run.ts`.
const OPTIONS_WITH_OPERAND: [&str; 7] = [
    "--import",
    "--require",
    "-r",
    "--loader",
    "--experimental-loader",
    "--env-file",
    "--tsconfig",
];

/// The guide that records a library's calls in a language; none when no guide covers it yet.
/// Each guide's own first lines say what it covers: the OpenAI SDK in Python; the `anthropic`
/// SDK; litellm in Python; Google's `google-genai` SDK; Python's `ollama` and `cohere` SDKs,
/// through OpenLLMetry's instrumentations ([`OPENLLMETRY_GUIDE`]); the `openai` and
/// `@anthropic-ai/sdk` packages and the AI SDK on Node; and the cloud providers' own logging for
/// their Bedrock and Vertex AI clients, with the botocore instrumentation as boto3's second route
/// ([`BEDROCK_ROUTE`]). LangChain's guide is its provider's for OpenAI (Azure OpenAI too),
/// Anthropic, Bedrock and Vertex AI; over any other provider it has none ([`guide_for`]).
pub fn guide_of(lang: Lang, library: &str) -> Option<&'static str> {
    match (lang.is_python(), library) {
        (true, "openai") => Some(PYTHON_OPENAI_GUIDE),
        (true, "anthropic") => Some(ANTHROPIC_GUIDE),
        (true, "litellm") => Some(LITELLM_GUIDE),
        (true, "google-genai") => Some(GOOGLE_GENAI_GUIDE),
        (true, "ollama" | "cohere") => Some(OPENLLMETRY_GUIDE),
        (true, "boto3" | "vertexai") => Some(CLOUDS_GUIDE),
        (false, "openai" | "@anthropic-ai/sdk" | "ai") => Some(NODE_GUIDE),
        (false, "@aws-sdk/client-bedrock-runtime") => Some(CLOUDS_GUIDE),
        _ => None,
    }
}

/// The guide that records one use's calls. LangChain has no instrumentation of its own in the
/// guides: its calls are recorded through the SDK of the provider under it, so over OpenAI (Azure
/// OpenAI too), Anthropic, Bedrock and Vertex AI they follow that provider's guide. Over any other
/// provider (Ollama and Cohere included, though their own Python SDKs have a guide), and when the
/// scan cannot tell the provider, they follow none.
pub fn guide_for(lang: Lang, library: &str, provider: Option<&str>) -> Option<&'static str> {
    match (lang.is_python(), library) {
        (false, "@langchain") => match provider? {
            "openai" | "azure_openai" | "anthropic" => Some(NODE_GUIDE),
            "bedrock" | "vertex" => Some(CLOUDS_GUIDE),
            _ => None,
        },
        (true, "langchain") => match provider? {
            "openai" | "azure_openai" => Some(PYTHON_OPENAI_GUIDE),
            "anthropic" => Some(ANTHROPIC_GUIDE),
            "bedrock" | "vertex" => Some(CLOUDS_GUIDE),
            _ => None,
        },
        _ => guide_of(lang, library),
    }
}

/// What the analysis saw in one Python file, for the choice.
pub struct PythonFile<'a> {
    pub rel: &'a str,
    pub main_guard: bool,
    pub web_app: bool,
    /// The module of a console script a `pyproject.toml` names ([`console_scripts`]).
    pub script: bool,
}

/// The files of the modules the console scripts of a `pyproject.toml` name, in its
/// `[project.scripts]` or `[tool.poetry.scripts]` table: `mytool = "mytool.cli:app"` gives
/// `mytool/cli.py`, or `src/mytool/cli.py`, or a package's `__init__.py`, beside the
/// `pyproject.toml`. Only the files `scanned` says the scan read.
pub fn console_scripts(rel: &str, text: &str, scanned: &dyn Fn(&str) -> bool) -> Vec<String> {
    let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
    let mut out = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_table = line == "[project.scripts]" || line == "[tool.poetry.scripts]";
            continue;
        }
        if !in_table || line.starts_with('#') {
            continue;
        }
        let Some((_, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches(|c| c == '"' || c == '\'');
        let module = value.split(':').next().unwrap_or("").trim();
        if module.is_empty()
            || !module
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            continue;
        }
        let base = module.replace('.', "/");
        let found = ["", "src/"].iter().find_map(|sub| {
            [
                format!("{sub}{base}.py"),
                format!("{sub}{base}/__init__.py"),
            ]
            .into_iter()
            .map(|f| joined(dir, &f))
            .find(|f| scanned(f))
        });
        out.extend(found);
    }
    out.sort();
    out.dedup();
    out
}

/// An AI library a file uses: a call site's library, or a lead's.
pub struct Use<'a> {
    pub path: &'a str,
    pub library: &'a str,
    /// The provider a call names, or a LangChain provider package's: LangChain's guide follows
    /// it ([`guide_for`]).
    pub provider: Option<&'a str>,
    /// A call (found by the scan or added), or a lead that stands for a call the scan cannot find:
    /// the import of a library whose calls it does not read (such as `cohere`), or a provider's
    /// address, which a raw HTTP call may use. Not a mere import of a library the scan reads, a
    /// key variable's read or a model base type.
    pub call: bool,
    /// A provider's address in a string (a `provider_url` lead): not a call or an import.
    pub address: bool,
    /// A raw HTTP call an `--add` entry points at ([`raw_http_call`]): not the SDK's.
    pub raw: bool,
}

/// The modules and functions a raw HTTP call is made with, by the callee's first name.
const RAW_HTTP: [&str; 15] = [
    "fetch",
    "axios",
    "got",
    "ky",
    "superagent",
    "needle",
    "undici",
    "ofetch",
    "$fetch",
    "http",
    "https",
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
];

/// Whether a callee, as an `--add` entry writes it, makes a raw HTTP call: `fetch`,
/// `window.fetch`, `axios.post`, `requests.post`, `httpx.post`, `urllib.request.urlopen`.
pub fn raw_http_call(call: &str) -> bool {
    let call = call.trim();
    let first = call.split(['.', '(']).next().unwrap_or("");
    let last = call.rsplit('.').next().unwrap_or("");
    RAW_HTTP.contains(&first) || last == "fetch"
}

fn gap(what: TracerGapKind, path: &str) -> TracerGap {
    TracerGap {
        what,
        path: path.to_string(),
    }
}

fn python_path(path: &str) -> bool {
    Lang::of(path).is_some_and(Lang::is_python)
}

fn node_path(path: &str) -> bool {
    Lang::of(path).is_some_and(|l| !l.is_python())
}

/// Folders whose start files are the repository's examples, demos, scripts, docs or tests, not
/// the app's own.
const ASIDE: [&str; 9] = [
    "examples",
    "example",
    "demos",
    "demo",
    "scripts",
    "docs",
    "test",
    "tests",
    "__tests__",
];

/// A file in one of the [`ASIDE`] folders.
fn aside(rel: &str) -> bool {
    rel.rsplit_once('/')
        .is_some_and(|(dir, _)| dir.split('/').any(|p| ASIDE.contains(&p)))
}

/// The first kind of Python start file that has files among `files`: a web app; a `wsgi.py` or
/// `asgi.py`, which a server loads (a Django project's, whose `manage.py` only runs its commands
/// and development server, is never one); the module a console script names; a main guard; a
/// package's `__main__.py`, which `python -m` runs; then `main.py`, `app.py`.
fn first_kind<'a>(files: &[&PythonFile<'a>]) -> Vec<&'a str> {
    fn named(f: &PythonFile<'_>, n: &str) -> bool {
        f.rel.rsplit('/').next() == Some(n)
    }
    let kinds: [fn(&PythonFile<'_>) -> bool; 7] = [
        |f| f.web_app,
        |f| named(f, "wsgi.py") || named(f, "asgi.py"),
        |f| f.script,
        |f| f.main_guard && !named(f, "manage.py"),
        |f| named(f, "__main__.py"),
        |f| named(f, "main.py"),
        |f| named(f, "app.py"),
    ];
    kinds
        .iter()
        .map(|kind| {
            files
                .iter()
                .filter(|f| kind(f))
                .map(|f| f.rel)
                .collect::<Vec<_>>()
        })
        .find(|k| !k.is_empty())
        .unwrap_or_default()
}

/// Python: a file that makes a FastAPI or Flask app, then a `wsgi.py` or `asgi.py` (a Django
/// project's), then the module a console script names, then one with
/// `if __name__ == "__main__"` (not `manage.py`), then a package's `__main__.py`, then `main.py`,
/// `app.py`. What a server loads comes first: a main guard is as often a script beside the app.
/// The first kind that has files decides. Its file is sure only when it is the one candidate:
/// with another start beside it (`others`, or several Procfile processes), it is a candidate.
/// Files under examples, demos, scripts, docs or tests count only when no other file is a start.
/// A main guard or a web app outside that kind that uses an AI library is named in `others`. No
/// entry when no Python file holds a call: an import alone is a lead to follow first, but the
/// import of a library whose calls the scan does not read, or a provider's address, stands for a
/// call it cannot find. `several`:
/// the Procfiles start more than one process. `already`: the tracing the Python files show the
/// app may already have.
pub fn python(
    files: &[PythonFile<'_>],
    uses: &[Use<'_>],
    several: bool,
    already: &[&str],
) -> Option<TracerEntry> {
    let mine: Vec<&Use<'_>> = uses.iter().filter(|u| python_path(u.path)).collect();
    if !mine.iter().any(|u| u.call) {
        return None;
    }
    let own: Vec<&PythonFile<'_>> = files.iter().filter(|f| !aside(f.rel)).collect();
    let all: Vec<&PythonFile<'_>> = files.iter().collect();
    let mut chosen = first_kind(&own);
    if chosen.is_empty() {
        chosen = first_kind(&all);
    }
    let uses_ai = |rel: &str| mine.iter().any(|u| u.path == rel);
    let mut others: Vec<&str> = own
        .iter()
        .filter(|f| (f.web_app || f.main_guard) && !chosen.contains(&f.rel) && uses_ai(f.rel))
        .map(|f| f.rel)
        .collect();
    shallowest_first(&mut others);
    others.truncate(MAX_CANDIDATES);
    let (file, candidates) = place(chosen, several || !others.is_empty());
    let coverable: Vec<&Use<'_>> = mine
        .iter()
        .filter(|u| !u.address && !u.raw)
        .copied()
        .collect();
    let mut checks = Vec::new();
    if file.is_none() && candidates.is_empty() && !coverable.is_empty() {
        checks.push(TracerCheck::NoStartFile);
    }
    if several || !others.is_empty() {
        checks.push(TracerCheck::SeveralProcesses);
    }
    if mine.iter().any(|u| u.address) {
        checks.push(TracerCheck::ProviderAddress);
    }
    let mut gaps: Vec<TracerGap> = mine
        .iter()
        .filter(|u| u.raw)
        .map(|u| gap(TracerGapKind::RawHttp, u.path))
        .collect();
    gaps.sort();
    gaps.dedup();
    let libraries = libraries(Lang::Python, &coverable);
    Some(TracerEntry {
        file,
        candidates,
        line: line(
            Lang::Python,
            already,
            &libraries,
            &gaps,
            NodeStarts::default(),
            false,
        ),
        libraries,
        others: others.into_iter().map(str::to_string).collect(),
        checks,
        not_covered: gaps,
        built: Vec::new(),
    })
}

/// A `package.json` the scan could read.
struct Package {
    /// Its folder, relative to the root; empty at the root.
    dir: String,
    json: serde_json::Value,
}

impl Package {
    fn read(root: &Path, rel: &str) -> Option<Package> {
        let text = read_text(&root.join(rel)).ok()?;
        let json = serde_json::from_str::<serde_json::Value>(&text).ok()?;
        Some(Package {
            dir: rel.rsplit_once('/').map_or("", |(d, _)| d).to_string(),
            json,
        })
    }

    /// Whether a file of the repository is in the package's folder.
    fn holds(&self, path: &str) -> bool {
        self.dir.is_empty()
            || path
                .strip_prefix(self.dir.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }

    fn script(&self) -> Option<&str> {
        self.json
            .get("scripts")
            .and_then(|s| s.get("start"))
            .and_then(|s| s.as_str())
    }

    /// Its `name`, by which the repository's other packages depend on it.
    fn name(&self) -> Option<&str> {
        self.json.get("name").and_then(|n| n.as_str())
    }

    /// The root of a workspace (`workspaces`, or a `pnpm-workspace.yaml` beside it): it names
    /// its members, and runs none of them.
    fn workspace_root(&self, root: &Path) -> bool {
        self.json.get("workspaces").is_some()
            || exists(root, &joined(&self.dir, "pnpm-workspace.yaml"))
    }

    /// Its start file: `main`, or the file its `start` script runs, inside the repository.
    fn start(&self) -> Option<String> {
        self.main_file().or_else(|| self.script_file())
    }

    /// Its `main` file, inside the repository.
    fn main_file(&self) -> Option<String> {
        let main = self.json.get("main").and_then(|m| m.as_str())?;
        self.inside(main)
    }

    /// The file its `start` script runs, inside the repository: the first source file it names
    /// that is neither an option (`--import=./setup.mjs`) nor an option's operand
    /// ([`OPTIONS_WITH_OPERAND`]: `--import ./setup.mjs`, `-r ./env.js`).
    fn script_file(&self) -> Option<String> {
        let mut words = self.script()?.split_whitespace();
        while let Some(word) = words.next() {
            if OPTIONS_WITH_OPERAND.contains(&word) {
                words.next();
            } else if !word.starts_with('-')
                && SOURCE_EXTENSIONS[1..].iter().any(|e| word.ends_with(e))
            {
                return self.inside(word);
            }
        }
        None
    }

    /// A path of the package's folder as a path of the repository, when it stays inside it.
    fn inside(&self, rel: &str) -> Option<String> {
        let file = joined(&self.dir, rel);
        let inside = !file.starts_with('/') && !file.split('/').any(|p| p == ".." || p.is_empty());
        inside.then_some(file)
    }

    /// The names of the packages it runs: its `dependencies` and `optionalDependencies`. A
    /// package named only among its `devDependencies` (a test or a benchmark's tool) is not run
    /// by its processes.
    fn dependency_names(&self) -> impl Iterator<Item = &str> {
        ["dependencies", "optionalDependencies"]
            .into_iter()
            .filter_map(|k| self.json.get(k).and_then(|d| d.as_object()))
            .flat_map(|d| d.keys().map(String::as_str))
    }

    /// Whether the package depends on `name`, for running or for building.
    fn depends(&self, name: &str) -> bool {
        ["dependencies", "devDependencies"]
            .iter()
            .any(|k| self.json.get(k).and_then(|d| d.get(name)).is_some())
    }

    /// A file of the package that runs in the browser by where it sits: in an Electron app's
    /// `renderer/` folder, or in the `src/` of a page a bundler builds (an `index.html` beside the
    /// `package.json`, and Vite, Create React App or Parcel among its dependencies). The file the
    /// `start` script runs (`node src/server.js`) is a server's, wherever it sits.
    fn browser_file(&self, root: &Path, path: &str) -> bool {
        if self.script_file().as_deref() == Some(path) {
            return false;
        }
        let inner = if self.dir.is_empty() {
            path
        } else {
            path.strip_prefix(self.dir.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
                .unwrap_or(path)
        };
        let folders: Vec<&str> = inner
            .rsplit_once('/')
            .map_or(Vec::new(), |(dir, _)| dir.split('/').collect());
        if self.depends("electron") && folders.contains(&"renderer") {
            return true;
        }
        let bundled = ["vite", "react-scripts", "parcel"]
            .iter()
            .any(|b| self.depends(b));
        bundled && folders.first() == Some(&"src") && exists(root, &joined(&self.dir, "index.html"))
    }

    /// A Next.js app: it depends on `next`, or has an `instrumentation` file at its root or in
    /// `src/`. It has no start file: `instrumentation.ts` loads the preload.
    fn next_js(&self, root: &Path) -> bool {
        let instrumentation = ["", "src/"].iter().any(|sub| {
            ["ts", "js", "mjs"].iter().any(|ext| {
                exists(
                    root,
                    &joined(&self.dir, &format!("{sub}instrumentation.{ext}")),
                )
            })
        });
        self.depends("next") || instrumentation
    }

    /// An app its `start` script runs with tsx.
    fn tsx(&self) -> bool {
        self.script().is_some_and(runs_tsx)
    }

    /// An ES-module app: `"type": "module"`, or a `.mjs` or `.mts` start file: the file the
    /// `start` script runs, else `main`.
    fn es_module(&self) -> bool {
        self.json.get("type").and_then(|t| t.as_str()) == Some("module")
            || self
                .script_file()
                .or_else(|| self.main_file())
                .is_some_and(|f| f.ends_with(".mjs") || f.ends_with(".mts"))
    }
}

/// A file of the repository that is there, and no link.
fn exists(root: &Path, rel: &str) -> bool {
    std::fs::symlink_metadata(root.join(rel)).is_ok_and(|m| m.is_file())
}

/// A `start` script that runs `tsx`: `tsx run.ts`, `npx tsx src/main.ts`,
/// `node --import tsx src/main.ts`.
fn runs_tsx(script: &str) -> bool {
    script.split_whitespace().any(|t| {
        let t = t.trim_matches(|c| c == '"' || c == '\'');
        t == "tsx" || t.starts_with("tsx/") || t == "--import=tsx" || t == "--loader=tsx"
    })
}

/// A route on the Edge runtime: `export const runtime = "edge"`, or `runtime: "edge"` in a route's
/// `config`.
fn edge_runtime(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim();
        (l.starts_with("export const runtime") || l.starts_with("runtime:")) && l.contains("edge")
    })
}

/// A file that runs in the browser: its first statement is `"use client"`, or it sits in a
/// `client/` folder.
fn in_browser(path: &str, text: &str) -> bool {
    let folders = path.rsplit_once('/').map_or("", |(d, _)| d);
    if folders.split('/').any(|p| p == "client") {
        return true;
    }
    let mut in_comment = false;
    for l in text.lines() {
        let l = l.trim();
        if in_comment {
            in_comment = !l.contains("*/");
            continue;
        }
        if l.is_empty() || l.starts_with("//") {
            continue;
        }
        if l.starts_with("/*") {
            in_comment = !l.contains("*/");
            continue;
        }
        let l = l.trim_end_matches(';');
        return l == "\"use client\"" || l == "'use client'";
    }
    false
}

/// Node: the packages that use an AI library, themselves or through a package of the repository
/// they depend on (a workspace's library), each started by its `main` or the file its `start`
/// script runs, when the repository holds that file; one under `dist/` or `build/` that it does
/// not hold, or under such a folder a `.gitignore` lists (`ignored_build`, the walk's rule), is
/// build output. A library, a package another package of the repository (a workspace's root
/// included) names among its `dependencies` or `optionalDependencies`, is run by those packages:
/// its `main` is what they import, never a start file, and only its own `start` script makes it a
/// process of its own. In a workspace, a member's `main` with no `start` script of its own is at
/// most a candidate, since a package may reach it with no dependency the scan can see. Several
/// starts are several processes, a Next.js app that uses one counted among them. The kit's
/// preload starts each in
/// CommonJS, in ES modules, under tsx, or from a Next.js app's `instrumentation.ts`, which needs
/// no start file. An Edge route, a file that runs in the browser, a raw HTTP call and `openai` in
/// an app tsx runs as CommonJS are places no guide covers yet: their calls give no library.
/// A start file is sure only when it is the one candidate: beside another start, a build output
/// or several Procfile processes, it is a candidate. No entry when no JavaScript or TypeScript
/// file uses an AI library. `already`: the tracing these files show the app may already have.
pub fn node(
    root: &Path,
    package_jsons: &[String],
    uses: &[Use<'_>],
    several: bool,
    already: &[&str],
    ignored_build: &dyn Fn(&str) -> bool,
) -> Option<TracerEntry> {
    let mine: Vec<&Use<'_>> = uses.iter().filter(|u| node_path(u.path)).collect();
    if mine.is_empty() {
        return None;
    }
    let packages: Vec<Package> = package_jsons
        .iter()
        .filter_map(|rel| Package::read(root, rel))
        .collect();
    // The package of a file: the deepest one whose folder holds it.
    let owner = |path: &str| -> Option<usize> {
        packages
            .iter()
            .enumerate()
            .filter(|(_, p)| p.holds(path))
            .max_by_key(|(_, p)| p.dir.len())
            .map(|(i, _)| i)
    };
    let mut gaps: Vec<TracerGap> = Vec::new();
    // Files that run outside Node.
    let mut paths: Vec<&str> = mine.iter().map(|u| u.path).collect();
    paths.sort_unstable();
    paths.dedup();
    let mut outside: Vec<&str> = Vec::new();
    let mut browser: Vec<&str> = Vec::new();
    for path in paths {
        let Ok(text) = read_text(&root.join(path)) else {
            continue;
        };
        if edge_runtime(&text) {
            gaps.push(gap(TracerGapKind::EdgeRuntime, path));
            outside.push(path);
        }
        if in_browser(path, &text)
            || owner(path).is_some_and(|i| packages[i].browser_file(root, path))
        {
            gaps.push(gap(TracerGapKind::Browser, path));
            outside.push(path);
            browser.push(path);
        }
    }
    // Every call found runs in the browser: no server-side tracer sees any of them.
    let all_browser = mine.iter().all(|u| browser.contains(&u.path));
    // Each package's dependents among the repository's packages: those that run it, by its name
    // among their dependencies. A workspace's root counts as any package: it lists its members in
    // `workspaces`, and runs those its dependencies name.
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, p) in packages.iter().enumerate() {
        if let Some(name) = p.name() {
            by_name.entry(name).or_default().push(i);
        }
    }
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); packages.len()];
    for (i, p) in packages.iter().enumerate() {
        for name in p.dependency_names() {
            for &j in by_name.get(name).into_iter().flatten() {
                if j != i && !dependents[j].contains(&i) {
                    dependents[j].push(i);
                }
            }
        }
    }
    // A library: a package another package of the repository depends on. It starts a process of
    // its own only with its own `start` script.
    let library: Vec<bool> = dependents.iter().map(|d| !d.is_empty()).collect();
    let starts_itself = |i: usize| !library[i] || packages[i].script().is_some();
    // The packages whose processes run a package's code: itself when it starts one, and each
    // package that depends on it, at any depth, that starts one.
    let runners: Vec<Vec<usize>> = (0..packages.len())
        .map(|i| {
            let mut seen = vec![false; packages.len()];
            seen[i] = true;
            let mut stack = vec![i];
            let mut out = Vec::new();
            while let Some(k) = stack.pop() {
                if starts_itself(k) {
                    out.push(k);
                }
                for &d in &dependents[k] {
                    if !seen[d] {
                        seen[d] = true;
                        stack.push(d);
                    }
                }
            }
            out.sort_unstable();
            out
        })
        .collect();
    // The packages whose processes run a call of a file: its package's runners, or, when none
    // runs it, its package itself (for how the preload starts, never for a start file).
    let run_by = |path: &str| -> Vec<usize> {
        match owner(path) {
            Some(o) if runners[o].is_empty() => vec![o],
            Some(o) => runners[o].clone(),
            None => Vec::new(),
        }
    };
    // The packages that start a process of the server running an AI library's use: a use in the
    // browser starts none (an Electron app's main file, or a bundle's entry, is no start for its
    // renderer's or its page's calls).
    let mut used: Vec<usize> = mine
        .iter()
        .filter(|u| !browser.contains(&u.path))
        .filter_map(|u| owner(u.path))
        .flat_map(|o| runners[o].iter().copied())
        .collect();
    used.sort_unstable();
    used.dedup();
    gaps.extend(
        mine.iter()
            .filter(|u| u.raw)
            .map(|u| gap(TracerGapKind::RawHttp, u.path)),
    );
    // tsx loads a CommonJS app's modules past the hook the OpenAI instrumentation sets on
    // `require`: under tsx, the `openai` SDK is recorded only in ES modules.
    let openai_sdk = |u: &Use<'_>| {
        u.library == "openai"
            || (u.library == "@langchain" && matches!(u.provider, Some("openai" | "azure_openai")))
    };
    let tsx_commonjs = |u: &Use<'_>| {
        openai_sdk(u)
            && !u.path.ends_with(".mjs")
            && !u.path.ends_with(".mts")
            && owner(u.path).is_some_and(|i| packages[i].tsx() && !packages[i].es_module())
    };
    let in_place = |u: &Use<'_>| !u.address && !u.raw && !outside.contains(&u.path);
    gaps.extend(
        mine.iter()
            .filter(|&&u| in_place(u) && tsx_commonjs(u))
            .map(|u| gap(TracerGapKind::TsxCommonjs, u.path)),
    );
    gaps.sort();
    gaps.dedup();
    let coverable = |u: &Use<'_>| in_place(u) && !tsx_commonjs(u);
    let guide = |u: &Use<'_>| guide_for(Lang::JavaScript, u.library, u.provider);
    // A call every process of which is a Next.js app's.
    let next_js = |u: &Use<'_>| {
        let by = run_by(u.path);
        !by.is_empty() && by.iter().all(|&i| packages[i].next_js(root))
    };
    // How the processes the preload records start: in a Next.js app, or else under node, in
    // ES modules or under tsx; a library's calls start as the packages that run it do.
    let mut starts = NodeStarts::default();
    for &u in mine
        .iter()
        .filter(|&&u| coverable(u) && guide(u) == Some(NODE_GUIDE))
    {
        let file_module = u.path.ends_with(".mjs") || u.path.ends_with(".mts");
        let by = run_by(u.path);
        if by.is_empty() {
            starts.node = true;
            starts.module |= file_module;
            continue;
        }
        for package in by.iter().map(|&i| &packages[i]) {
            if package.next_js(root) {
                starts.next = true;
                continue;
            }
            starts.node = true;
            starts.module |= file_module || package.es_module();
            starts.tsx |= package.tsx();
        }
    }
    // A cloud client is recorded by its provider's logging wherever it runs.
    let listed: Vec<&Use<'_>> = mine
        .iter()
        .copied()
        .filter(|&u| coverable(u) || (!u.address && !u.raw && guide(u) == Some(CLOUDS_GUIDE)))
        .collect();
    let mut found: Vec<String> = Vec::new();
    let mut built: Vec<String> = Vec::new();
    // Next.js apps with no start file to name: each is a process all the same.
    let mut next_apps = 0usize;
    // In a workspace, a member's `main` with no `start` script of its own may be a library whose
    // dependents the scan cannot see (one reached through a path alias or a relative import): it
    // may be a candidate, never the sure start file.
    let in_workspace = packages.iter().any(|p| p.workspace_root(root));
    let mut main_only: Vec<String> = Vec::new();
    for &i in &used {
        // A library's `main` is what the packages that run it import, never a start file.
        let start = if library[i] {
            packages[i].script_file()
        } else {
            packages[i].start()
        };
        let Some(start) = start else {
            if packages[i].next_js(root) {
                next_apps += 1;
            }
            continue;
        };
        // In a build folder a `.gitignore` lists, a start file is the build's output even when a
        // local build left it on disk; in one the repository holds, it is the repository's.
        let ignored = ignored_build(&start);
        if exists(root, &start) && !ignored {
            if in_workspace && !packages[i].workspace_root(root) && packages[i].script().is_none() {
                main_only.push(start.clone());
            }
            found.push(start);
        } else if ignored || start.split('/').any(|p| BUILD_FOLDERS.contains(&p)) {
            built.push(start);
        }
    }
    // Examples, demos, scripts, docs and tests start only when nothing else does.
    if found.iter().chain(&built).any(|f| !aside(f)) {
        found.retain(|f| !aside(f));
        built.retain(|f| !aside(f));
    }
    found.sort();
    found.dedup();
    built.sort();
    built.dedup();
    let many = found.len() + built.len() + next_apps > 1;
    let unsure = found.iter().any(|f| main_only.contains(f));
    let (file, candidates) = place(
        found.iter().map(String::as_str).collect(),
        several || many || unsure,
    );
    let mut checks = Vec::new();
    // A Next.js app has no start file to find: `instrumentation.ts` loads the preload.
    if file.is_none()
        && candidates.is_empty()
        && built.is_empty()
        && mine.iter().any(|&u| coverable(u) && !next_js(u))
    {
        checks.push(TracerCheck::NoStartFile);
    }
    if several || many {
        checks.push(TracerCheck::SeveralProcesses);
    }
    if !built.is_empty() {
        checks.push(TracerCheck::BuildOutput);
    }
    if mine.iter().any(|u| u.address) {
        checks.push(TracerCheck::ProviderAddress);
    }
    let libraries = libraries(Lang::JavaScript, &listed);
    Some(TracerEntry {
        file,
        candidates,
        line: line(
            Lang::JavaScript,
            already,
            &libraries,
            &gaps,
            starts,
            all_browser,
        ),
        libraries,
        others: Vec::new(),
        checks,
        not_covered: gaps,
        built,
    })
}

/// The processes the Procfiles at `rels` start, in their order: each `name: command` line's
/// name, and the scanned file its command runs or loads when the scan can tell. Nothing else of
/// a command is kept, since it may hold a setting's value.
pub fn starts(root: &Path, rels: &[String], scanned: &dyn Fn(&str) -> bool) -> Vec<TracerStart> {
    let mut out = Vec::new();
    for rel in rels {
        let Ok(text) = read_text(&root.join(rel)) else {
            continue;
        };
        out.extend(procfile(rel, &text, scanned));
    }
    out.truncate(MAX_STARTS);
    out
}

/// The processes one Procfile starts.
pub fn procfile(rel: &str, text: &str, scanned: &dyn Fn(&str) -> bool) -> Vec<TracerStart> {
    let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, command)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if !process_name(name) {
            continue;
        }
        out.push(TracerStart {
            path: rel.to_string(),
            name: name.to_string(),
            file: started_file(dir, command, scanned),
        });
        if out.len() >= MAX_STARTS {
            break;
        }
    }
    out
}

/// A Procfile's process name: 1 to 64 letters, digits, `_` and `-`.
fn process_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// The scanned file a command runs or loads: a source file it names (`python worker.py`,
/// `node server.js`), a module after `-m`, `-A` or `--app`, or a server's `module:app`
/// (`gunicorn app.server:app`). Relative to the Procfile's folder.
fn started_file(dir: &str, command: &str, scanned: &dyn Fn(&str) -> bool) -> Option<String> {
    let tokens: Vec<&str> = command
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '"' || c == '\''))
        .collect();
    let mut tried: Vec<String> = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if t.contains('=') || t.contains('$') {
            continue;
        }
        let after_flag = i > 0 && ["-m", "-A", "--app"].contains(&tokens[i - 1]);
        if SOURCE_EXTENSIONS.iter().any(|e| t.ends_with(e)) {
            tried.push(joined(dir, t));
        } else if let Some(module) = t.split_once(':').map(|(m, _)| m).filter(|m| !m.is_empty()) {
            tried.extend(module_files(dir, module));
        } else if after_flag {
            tried.extend(module_files(dir, t));
        }
    }
    tried.into_iter().find(|p| scanned(p))
}

/// The files a dotted Python module may be: `a.b` is `a/b.py`, `a/b/__main__.py` (what
/// `python -m` runs in a package) or `a/b/__init__.py`.
fn module_files(dir: &str, module: &str) -> Vec<String> {
    if !module
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Vec::new();
    }
    let base = module.replace('.', "/");
    ["{}.py", "{}/__main__.py", "{}/__init__.py"]
        .iter()
        .map(|f| joined(dir, &f.replace("{}", &base)))
        .collect()
}

fn joined(dir: &str, file: &str) -> String {
    let file = file.trim_start_matches("./");
    if dir.is_empty() {
        file.to_string()
    } else {
        format!("{dir}/{file}")
    }
}

fn shallowest_first(found: &mut Vec<&str>) {
    found.sort_by_key(|p| (p.matches('/').count(), p.to_string()));
    found.dedup();
}

/// One start file is sure, unless another process starts beside it (`more`); otherwise they are
/// candidates, up to three.
fn place(mut found: Vec<&str>, more: bool) -> (Option<String>, Vec<String>) {
    shallowest_first(&mut found);
    match found.as_slice() {
        [one] if !more => (Some(one.to_string()), Vec::new()),
        _ => (
            None,
            found
                .iter()
                .take(MAX_CANDIDATES)
                .map(|s| s.to_string())
                .collect(),
        ),
    }
}

/// Each library the uses name, by name, with its guide: once for each guide its calls follow, as
/// LangChain's follow the provider under them. An address names no library here: a raw HTTP call
/// is not the SDK's, and the check says so. In Python beside litellm, the `openai` SDK follows the
/// litellm guide, which records both with one family of instrumentation.
fn libraries(lang: Lang, uses: &[&Use<'_>]) -> Vec<TracerLibrary> {
    let kept: Vec<&&Use<'_>> = uses.iter().filter(|u| !u.address && !u.raw).collect();
    let with_litellm = lang.is_python() && kept.iter().any(|u| u.library == "litellm");
    let mut pairs: Vec<(&str, Option<&str>)> = kept
        .iter()
        .map(|u| {
            // Beside litellm, the `openai` SDK is recorded by OpenLLMetry's package, whether it
            // is called directly or under LangChain.
            let guide = match guide_for(lang, u.library, u.provider) {
                Some(PYTHON_OPENAI_GUIDE) if with_litellm => Some(LITELLM_GUIDE),
                guide => guide,
            };
            (u.library, guide)
        })
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    pairs
        .into_iter()
        .map(|(l, g)| TracerLibrary {
            library: l.to_string(),
            guide: g.map(str::to_string),
        })
        .collect()
}

/// `a`, `a and b`, `a, b and c`.
fn listed(items: &[&str], last: &str) -> String {
    match items {
        [] => String::new(),
        [one] => one.to_string(),
        [rest @ .., end] => format!("{} {last} {end}", rest.join(", ")),
    }
}

/// What a sentence calls a kind of place no guide covers.
pub fn gap_kind_name(kind: TracerGapKind) -> &'static str {
    match kind {
        TracerGapKind::EdgeRuntime => "Edge routes",
        TracerGapKind::Browser => "calls made from the browser",
        TracerGapKind::RawHttp => "raw HTTP calls",
        TracerGapKind::TsxCommonjs => "openai in an app tsx runs as CommonJS",
    }
}

/// How the Node processes the kit's preload records start.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NodeStarts {
    /// Under node, outside a Next.js app.
    pub node: bool,
    /// In ES modules.
    pub module: bool,
    /// Under tsx.
    pub tsx: bool,
    /// In a Next.js app.
    pub next: bool,
}

/// The advice in sentences: first the tracing the app may already have (`already`, by
/// [`existing_tracing`]'s names), to ask about before adding a tracer; then the launcher, how each
/// kind of Node process takes the preload (`starts`), and the guide of each library a launcher
/// guide covers; the cloud logging for those the clouds guide covers; the libraries no guide
/// covers; then the places no guide covers.
pub fn line(
    lang: Lang,
    already: &[&str],
    libraries: &[TracerLibrary],
    gaps: &[TracerGap],
    starts: NodeStarts,
    all_browser: bool,
) -> String {
    let mut by_guide: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut clouds: Vec<&str> = Vec::new();
    let mut none: Vec<&str> = Vec::new();
    for l in libraries {
        match l.guide.as_deref() {
            Some(CLOUDS_GUIDE) => clouds.push(&l.library),
            Some(g) => by_guide.entry(g).or_default().push(&l.library),
            None => none.push(&l.library),
        }
    }
    let mut parts: Vec<String> = Vec::new();
    let mut tools: Vec<&str> = already.to_vec();
    tools.sort_unstable();
    tools.dedup();
    for (name, kind) in tools.iter().filter_map(|t| existing_tracing(t)) {
        parts.push(format!(
            "This app may already send traces to {name}: ask the company which processes send \
             traces there; name it as a source ({kind}) for those, and add the tracer below to \
             the others."
        ));
    }
    if !by_guide.is_empty() {
        if lang.is_python() {
            parts.push(PYTHON_START.to_string());
        } else {
            // Under node, unless every process the preload records is a Next.js app's.
            if starts.node || !starts.next {
                parts.push(NODE_START.to_string());
            }
            for (on, sentence) in [
                (starts.module, NODE_MODULE),
                (starts.tsx, NODE_TSX),
                (starts.next, NODE_NEXT),
            ] {
                if on {
                    parts.push(sentence.to_string());
                }
            }
        }
        for (guide, libs) in &by_guide {
            parts.push(format!("For {}, follow {guide}.", listed(libs, "and")));
            if *guide == LITELLM_GUIDE && (libs.contains(&"openai") || libs.contains(&"langchain"))
            {
                parts.push(INSTEAD_OF.to_string());
            }
            if *guide == NODE_GUIDE {
                for (library, sentence) in [
                    ("ai", NODE_AI),
                    ("@anthropic-ai/sdk", NODE_ANTHROPIC),
                    ("@langchain", NODE_LANGCHAIN),
                ] {
                    if libs.contains(&library) {
                        parts.push(sentence.to_string());
                    }
                }
                parts.push(NODE_EXIT.to_string());
            }
        }
        if lang.is_python() && by_guide.values().any(|libs| libs.contains(&"langchain")) {
            parts.push(PYTHON_LANGCHAIN.to_string());
        }
    }
    // A library some of whose calls follow a guide, through the provider under it: the rest.
    let guided: Vec<&str> = by_guide
        .values()
        .flatten()
        .chain(&clouds)
        .copied()
        .collect();
    let none: Vec<String> = none
        .iter()
        .map(|l| {
            if guided.contains(l) {
                format!("{l}'s other providers")
            } else {
                l.to_string()
            }
        })
        .collect();
    let none: Vec<&str> = none.iter().map(String::as_str).collect();
    if !clouds.is_empty() {
        parts.push(format!(
            "For {}, switch on the cloud provider's own logging of model calls, as {CLOUDS_GUIDE} \
             says: no code change and no launcher.",
            listed(&clouds, "and")
        ));
        if lang.is_python() && clouds.contains(&"boto3") {
            parts.push(BEDROCK_ROUTE.to_string());
        }
    }
    // Not "will not record": a library may call a covered SDK inside it on some routes (LangChain's
    // `ChatOpenAI` goes through the `openai` SDK), and only on those.
    if !none.is_empty() {
        parts.push(format!(
            "No guide covers {} yet: do not count on the guides to record {} calls.",
            listed(&none, "or"),
            if none.len() == 1 { "its" } else { "their" }
        ));
    }
    if all_browser {
        parts.push(ALL_BROWSER.to_string());
    }
    let mut kinds: Vec<TracerGapKind> = gaps.iter().map(|g| g.what).collect();
    kinds.sort_unstable();
    kinds.dedup();
    if !kinds.is_empty() {
        let names: Vec<&str> = kinds.iter().map(|k| gap_kind_name(*k)).collect();
        parts.push(format!(
            "No guide covers {} yet: do not count on the guides to record those calls.",
            listed(&names, "or")
        ));
    }
    if parts.is_empty() {
        parts.push(NO_GUIDE.to_string());
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uses<'a>(pairs: &[(&'a str, &'a str)]) -> Vec<Use<'a>> {
        pairs
            .iter()
            .map(|&(path, library)| Use {
                path,
                library,
                provider: None,
                call: true,
                address: false,
                raw: false,
            })
            .collect()
    }

    #[test]
    fn a_web_app_wins_over_a_main_guard() {
        let files = [
            PythonFile {
                rel: "app/server.py",
                main_guard: false,
                web_app: true,
                script: false,
            },
            PythonFile {
                rel: "tools/run.py",
                main_guard: true,
                web_app: false,
                script: false,
            },
        ];
        let e = python(&files, &uses(&[("app/server.py", "openai")]), false, &[]).unwrap();
        assert_eq!(e.file.as_deref(), Some("app/server.py"));
        assert!(e.line.starts_with(PYTHON_START), "{}", e.line);
        // The script uses no AI library: it is not named beside the app.
        assert!(e.others.is_empty());
        assert!(e.checks.is_empty());
    }

    #[test]
    fn a_main_guard_wins_when_there_is_no_web_app() {
        let mut files = vec![
            PythonFile {
                rel: "main.py",
                main_guard: false,
                web_app: false,
                script: false,
            },
            PythonFile {
                rel: "tools/run.py",
                main_guard: true,
                web_app: false,
                script: false,
            },
        ];
        let used = uses(&[("main.py", "anthropic")]);
        let e = python(&files, &used, false, &[]).unwrap();
        assert_eq!(e.file.as_deref(), Some("tools/run.py"));
        // The guard wins only while no file makes a web app.
        files.push(PythonFile {
            rel: "web/app.py",
            main_guard: false,
            web_app: true,
            script: false,
        });
        let e = python(&files, &used, false, &[]).unwrap();
        assert_eq!(e.file.as_deref(), Some("web/app.py"));
    }

    #[test]
    fn several_of_a_kind_are_candidates_shallowest_first() {
        let files: Vec<PythonFile<'_>> = ["a/b/c.py", "x.py", "a/y.py", "z.py"]
            .iter()
            .map(|r| PythonFile {
                rel: r,
                main_guard: true,
                web_app: false,
                script: false,
            })
            .collect();
        let e = python(&files, &uses(&[("lib/ask.py", "openai")]), false, &[]).unwrap();
        assert_eq!(e.file, None);
        assert_eq!(e.candidates, ["x.py", "z.py", "a/y.py"]);
        assert!(e.checks.is_empty());
    }

    #[test]
    fn no_entry_for_a_language_that_uses_no_ai_library() {
        let files = [PythonFile {
            rel: "main.py",
            main_guard: true,
            web_app: false,
            script: false,
        }];
        assert!(python(&files, &uses(&[("web/a.ts", "openai")]), true, &[]).is_none());
        let dir = tempfile::tempdir().unwrap();
        let none = node(
            dir.path(),
            &[],
            &uses(&[("main.py", "openai")]),
            true,
            &[],
            &|_| false,
        );
        assert!(none.is_none());
    }

    #[test]
    fn node_reads_main_then_the_start_script() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("web")).unwrap();
        std::fs::write(
            dir.path().join("web/package.json"),
            r#"{"scripts": {"start": "node --enable-x server/index.js"}}"#,
        )
        .unwrap();
        let used = uses(&[("web/server/a.ts", "@anthropic-ai/sdk")]);
        let package = ["web/package.json".to_string()];
        // A start file the repository does not hold is no start file.
        let e = node(dir.path(), &package, &used, false, &[], &|_| false).unwrap();
        assert_eq!(e.file, None);
        std::fs::create_dir_all(dir.path().join("web/server")).unwrap();
        std::fs::write(dir.path().join("web/server/index.js"), "").unwrap();
        let e = node(dir.path(), &package, &used, false, &[], &|_| false).unwrap();
        assert_eq!(e.file.as_deref(), Some("web/server/index.js"));
        assert!(e.line.starts_with(NODE_START), "{}", e.line);
        assert!(e.line.contains(NODE_GUIDE), "{}", e.line);
    }

    #[test]
    fn raw_http_calls_tsx_starts_edge_routes_and_browser_files_are_known() {
        for raw in [
            "fetch",
            "window.fetch",
            "globalThis.fetch",
            "axios.post",
            "requests.post",
            "httpx.post",
            "urllib.request.urlopen",
        ] {
            assert!(raw_http_call(raw), "{raw}");
        }
        for sdk in [
            "client.chat.completions.create",
            "self._call",
            "fetcher.run",
        ] {
            assert!(!raw_http_call(sdk), "{sdk}");
        }
        assert!(runs_tsx("tsx run.ts"));
        assert!(runs_tsx("node --import tsx src/main.ts"));
        assert!(runs_tsx("npx tsx watch src/index.ts"));
        assert!(!runs_tsx("node server.js"));
        assert!(!runs_tsx("node dist/tsx-free.js"));
        assert!(edge_runtime(
            "import x from \"y\";\nexport const runtime = 'edge';\n"
        ));
        assert!(edge_runtime(
            "export const config = {\n  runtime: \"edge\",\n};\n"
        ));
        assert!(!edge_runtime("export const runtime = \"nodejs\";\n"));
        assert!(in_browser(
            "src/Chat.tsx",
            "// a comment\n\"use client\";\nimport x from \"y\";\n"
        ));
        assert!(in_browser(
            "src/Chat.tsx",
            "/* a\n   block */\n'use client'\n"
        ));
        assert!(in_browser(
            "client/components/App.jsx",
            "export default 1;\n"
        ));
        assert!(!in_browser(
            "src/server.ts",
            "import x from \"y\";\n\"use client\";\n"
        ));
        assert!(!in_browser(
            "src/clients/openai.ts",
            "export const c = 1;\n"
        ));
    }

    #[test]
    fn the_line_names_each_guide_for_its_libraries_and_each_library_no_guide_covers() {
        let libs = |pairs: &[(&str, Option<&str>)]| -> Vec<TracerLibrary> {
            pairs
                .iter()
                .map(|(l, g)| TracerLibrary {
                    library: l.to_string(),
                    guide: g.map(str::to_string),
                })
                .collect()
        };
        let line = line(
            Lang::Python,
            &[],
            &libs(&[
                ("anthropic", Some(ANTHROPIC_GUIDE)),
                ("boto3", Some(CLOUDS_GUIDE)),
                ("llama-index", None),
                ("mistralai", None),
                ("openai", Some(PYTHON_OPENAI_GUIDE)),
            ]),
            &[],
            NodeStarts::default(),
            false,
        );
        assert_eq!(
            line,
            format!(
                "{PYTHON_START} For anthropic, follow {ANTHROPIC_GUIDE}. For openai, follow \
                 {PYTHON_OPENAI_GUIDE}. For boto3, switch on the cloud provider's own logging of \
                 model calls, as {CLOUDS_GUIDE} says: no code change and no launcher. \
                 {BEDROCK_ROUTE} No guide covers llama-index or mistralai yet: do not count on the \
                 guides to record their calls."
            )
        );
        // litellm beside the openai SDK: one guide for both, and the rule that keeps the OpenAI
        // guide's package out.
        let uses = [
            Use {
                path: "app/main.py",
                library: "litellm",
                provider: None,
                call: true,
                address: false,
                raw: false,
            },
            Use {
                path: "app/direct.py",
                library: "openai",
                provider: None,
                call: true,
                address: false,
                raw: false,
            },
        ];
        let refs: Vec<&Use<'_>> = uses.iter().collect();
        let both = libraries(Lang::Python, &refs);
        assert_eq!(
            super::line(Lang::Python, &[], &both, &[], NodeStarts::default(), false),
            format!("{PYTHON_START} For litellm and openai, follow {LITELLM_GUIDE}. {INSTEAD_OF}")
        );
        // The places no guide covers, after the libraries, each kind named once.
        let gaps = [
            gap(TracerGapKind::EdgeRuntime, "app/api/x/route.ts"),
            gap(TracerGapKind::RawHttp, "a.js"),
            gap(TracerGapKind::RawHttp, "b.js"),
        ];
        assert_eq!(
            super::line(
                Lang::JavaScript,
                &[],
                &[],
                &gaps,
                NodeStarts::default(),
                false
            ),
            "No guide covers Edge routes or raw HTTP calls yet: do not count on the guides to \
             record those calls."
        );
        // Without litellm, openai keeps the OpenAI guide.
        assert_eq!(
            libraries(Lang::Python, &refs[1..])[0].guide.as_deref(),
            Some(PYTHON_OPENAI_GUIDE)
        );
        let node_line = super::line(
            Lang::TypeScript,
            &[],
            &libs(&[
                ("@anthropic-ai/sdk", Some(NODE_GUIDE)),
                ("openai", Some(NODE_GUIDE)),
            ]),
            &[],
            NodeStarts {
                node: true,
                ..NodeStarts::default()
            },
            false,
        );
        assert_eq!(
            node_line,
            format!(
                "{NODE_START} For @anthropic-ai/sdk and openai, follow {NODE_GUIDE}. \
                 {NODE_ANTHROPIC} {NODE_EXIT}"
            )
        );
        // Each way a Node process takes the preload, after the command for node; a Next.js app
        // alone gets no command for node.
        let all = NodeStarts {
            node: true,
            module: true,
            tsx: true,
            next: true,
        };
        let openai = libs(&[("openai", Some(NODE_GUIDE))]);
        assert_eq!(
            super::line(Lang::JavaScript, &[], &openai, &[], all, false),
            format!(
                "{NODE_START} {NODE_MODULE} {NODE_TSX} {NODE_NEXT} For openai, follow \
                 {NODE_GUIDE}. {NODE_EXIT}"
            )
        );
        let next = NodeStarts {
            next: true,
            ..NodeStarts::default()
        };
        assert_eq!(
            super::line(Lang::JavaScript, &[], &openai, &[], next, false),
            format!("{NODE_NEXT} For openai, follow {NODE_GUIDE}. {NODE_EXIT}")
        );
        // LangChain through two providers, one no guide covers: the rest is named as such.
        let chain = libs(&[
            ("@langchain", None),
            ("@langchain", Some(NODE_GUIDE)),
            ("ai", Some(NODE_GUIDE)),
        ]);
        assert_eq!(
            super::line(
                Lang::JavaScript,
                &[],
                &chain,
                &[],
                NodeStarts::default(),
                false
            ),
            format!(
                "{NODE_START} For @langchain and ai, follow {NODE_GUIDE}. {NODE_AI} \
                 {NODE_LANGCHAIN} {NODE_EXIT} No guide covers @langchain's other providers yet: \
                 do not count on the guides to record its calls."
            )
        );
        // Tracing the app may already have comes first, once for each kind, sorted.
        let asked = super::line(
            Lang::JavaScript,
            &["langsmith", "@vercel/otel", "langsmith", "unknown"],
            &openai,
            &[],
            NodeStarts::default(),
            false,
        );
        assert!(
            asked.starts_with(
                "This app may already send traces to an OpenTelemetry backend, through \
                 @vercel/otel: ask the company which processes send traces there; name it as a \
                 source (kind \"otel\", for OTLP JSON files) for those, and add the tracer below \
                 to the others. This app may already send traces to LangSmith:"
            ),
            "{asked}"
        );
        assert_eq!(asked.matches("LangSmith").count(), 1, "{asked}");
        assert_eq!(
            super::line(Lang::Python, &[], &[], &[], NodeStarts::default(), false),
            NO_GUIDE
        );
    }

    #[test]
    fn a_procfile_gives_names_and_the_files_the_scan_read() {
        let scanned = |p: &str| {
            [
                "svc/app/server.py",
                "svc/worker/__main__.py",
                "svc/tasks.py",
                "svc/run.js",
            ]
            .contains(&p)
        };
        let text = "# processes\n\
                    web: gunicorn --bind 0.0.0.0:$PORT app.server:app\n\
                    worker: python -m worker\n\
                    beat: celery -A tasks beat\n\
                    node: node ./run.js\n\
                    release: KEY=x python migrate.py\n\
                    bad name: python x.py\n\
                    \n\
                    no colon here\n";
        let got = procfile("svc/Procfile", text, &scanned);
        let names: Vec<(&str, Option<&str>)> = got
            .iter()
            .map(|s| (s.name.as_str(), s.file.as_deref()))
            .collect();
        assert_eq!(
            names,
            [
                ("web", Some("svc/app/server.py")),
                ("worker", Some("svc/worker/__main__.py")),
                ("beat", Some("svc/tasks.py")),
                ("node", Some("svc/run.js")),
                ("release", None),
            ]
        );
        assert!(got.iter().all(|s| s.path == "svc/Procfile"));
    }

    /// Each guide the scan names is one the public repository holds, and a guide with a launcher
    /// shows it.
    #[test]
    fn every_guide_named_is_in_the_repository_and_shows_its_launcher() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        for (guide, launcher) in GUIDES {
            let text = std::fs::read_to_string(root.join(guide))
                .unwrap_or_else(|_| panic!("{guide} is not in the repository"));
            if let Some(launcher) = launcher {
                assert!(text.contains(launcher), "{guide} does not show {launcher}");
            }
        }
        for line in [PYTHON_START, NODE_START] {
            assert!(
                line.contains(PYTHON_LAUNCHER) || line.contains(NODE_LAUNCHER),
                "{line}"
            );
        }
        // The preload the Node sentences name is in the repository, and the Node guide shows each
        // way of starting it.
        let node = std::fs::read_to_string(root.join(NODE_GUIDE)).unwrap();
        for preload in [NODE_PRELOAD, NODE_PRELOAD_MODULE] {
            assert!(
                root.join(preload).is_file(),
                "{preload} is not in the repository"
            );
            assert!(
                node.contains(preload),
                "{NODE_GUIDE} does not show {preload}"
            );
        }
        for sentence in [NODE_START, NODE_MODULE, NODE_TSX, NODE_NEXT] {
            assert!(sentence.contains("capture/node/preload."), "{sentence}");
        }
        for shown in [
            "NODE_OPTIONS",
            "instrumentation.ts",
            "CLEDION_PRELOAD",
            "serverExternalPackages",
            "@ai-sdk/otel",
        ] {
            assert!(node.contains(shown), "{NODE_GUIDE} does not show {shown}");
        }
        for (lang, library) in [
            (Lang::Python, "openai"),
            (Lang::Python, "anthropic"),
            (Lang::Python, "boto3"),
            (Lang::Python, "vertexai"),
            (Lang::Python, "litellm"),
            (Lang::Python, "google-genai"),
            // OpenLLMetry records them, and the reader reads their spans.
            (Lang::Python, "ollama"),
            (Lang::Python, "cohere"),
            (Lang::JavaScript, "openai"),
            (Lang::TypeScript, "@anthropic-ai/sdk"),
            (Lang::TypeScript, "ai"),
            (Lang::TypeScript, "@aws-sdk/client-bedrock-runtime"),
        ] {
            let guide = guide_of(lang, library).unwrap();
            assert!(GUIDES.iter().any(|(g, _)| *g == guide), "{guide}");
        }
        for (lang, library) in [
            (Lang::TypeScript, "litellm"),
            (Lang::Python, "langchain"),
            (Lang::Python, "llama-index"),
            (Lang::Python, "mistralai"),
            // The OpenLLMetry guide is Python's: Node's `ollama` package has none.
            (Lang::TypeScript, "ollama"),
            (Lang::Python, "@anthropic-ai/sdk"),
            (Lang::TypeScript, "anthropic"),
            (Lang::Python, "ai"),
            (Lang::TypeScript, "@langchain"),
        ] {
            assert_eq!(guide_of(lang, library), None, "{library}");
        }
    }

    /// LangChain.js follows the provider under it: the preload records the openai and Anthropic
    /// SDKs, the cloud logging Bedrock and Vertex AI, and nothing the rest.
    #[test]
    fn langchain_js_follows_its_provider() {
        let js = Lang::TypeScript;
        for (provider, guide) in [
            (Some("openai"), Some(NODE_GUIDE)),
            (Some("azure_openai"), Some(NODE_GUIDE)),
            (Some("anthropic"), Some(NODE_GUIDE)),
            (Some("bedrock"), Some(CLOUDS_GUIDE)),
            (Some("vertex"), Some(CLOUDS_GUIDE)),
            (Some("google"), None),
            (Some("ollama"), None),
            (Some("unknown"), None),
            (None, None),
        ] {
            assert_eq!(guide_for(js, "@langchain", provider), guide, "{provider:?}");
        }
        // The provider changes no other library's guide.
        assert_eq!(guide_for(js, "openai", Some("ollama")), Some(NODE_GUIDE));
        // LangChain in Python, the same way, with the Python guides.
        for (provider, guide) in [
            (Some("openai"), Some(PYTHON_OPENAI_GUIDE)),
            (Some("azure_openai"), Some(PYTHON_OPENAI_GUIDE)),
            (Some("anthropic"), Some(ANTHROPIC_GUIDE)),
            (Some("bedrock"), Some(CLOUDS_GUIDE)),
            (Some("google"), None),
            (None, None),
        ] {
            assert_eq!(
                guide_for(Lang::Python, "langchain", provider),
                guide,
                "{provider:?}"
            );
        }
        for (module, provider) in [
            ("@langchain/openai", Some("openai")),
            ("@langchain/anthropic", Some("anthropic")),
            ("@langchain/aws", Some("bedrock")),
            ("@langchain/google-vertexai", Some("vertex")),
            ("@langchain/google-genai", Some("google")),
            ("langchain_openai", Some("openai")),
            ("langchain_openai.chat_models", Some("openai")),
            ("langchain_google_vertexai", Some("vertex")),
            ("@langchain/core", None),
            ("langchain.chat_models", None),
            ("openai", None),
        ] {
            assert_eq!(
                crate::catalog::langchain_package_provider(module),
                provider,
                "{module}"
            );
        }
    }
}
