//! `scan/<name>.json`: what the scan found in one repository, what a model said about each
//! process, and what the rules decided. Strict and versioned, like every file of the kit. The
//! contract with the tracer and the join is [`ScanFile`]'s description, so the schema carries it.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const SCAN_KIND: &str = "cledion.audit_scan";
pub const SCAN_VERSION: &str = "1.2.0";
/// What the schemas allow in `schema_version`: a whole version of major 1.
pub const VERSION_PATTERN: &str = r"^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$";

/// The scan of one repository.
///
/// The contract with the tracer and the join:
///
/// - A process's key is `code:<path>::<function>`. `path` is relative to the repository root,
///   with `/` separators. `function` is the qualified name inside the file: `Class.method`,
///   `function`, `outer.<locals>.inner` for a nested Python function, `POST /summarize` for a
///   handler written in place in an Express or Fastify route (`app.post("/summarize", ...)`,
///   with ` (line N)` after it when the file names that route twice), or `<module>` for code at
///   the top level.
/// - The tracer writes OpenTelemetry's stable `code.file.path` (absolute, at run time),
///   `code.function.name` (`<module>.<qualname>`) and `code.line.number`, and
///   `cledion.code.callers`: up to three further frames of the app, each `path:qualname:line`.
/// - The join: a trace's absolute path matches a scanned `path` by the longest common path
///   suffix of at least one whole component, case kept on Unix and folded on Windows; its
///   function name matches when it equals the scanned `function` or ends with `.` and it; two
///   equally good matches make no join, and the case is counted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanFile {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub kind: String,
    /// The repository folder's name, or the name `scan --name` gave the scan.
    pub repository: String,
    /// Where the code was read from: the folder's absolute path, links resolved, or the address
    /// `--git` cloned. A later scan of another source under the same name is refused, so one
    /// scan file never holds two repositories. Absent from a file written before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned_from: Option<String>,
    /// The commit `.git/HEAD` names, when the folder has one.
    pub commit: Option<String>,
    /// When the scan ran (RFC 3339, UTC).
    pub scanned_at: String,
    pub counts: Counts,
    pub call_sites: Vec<CallSite>,
    pub processes: Vec<Process>,
    pub wrappers: Vec<Wrapper>,
    /// Hard-coded keys: their place and kind only, never their value.
    pub key_places: Vec<KeyPlace>,
    /// Every import of an AI library, and whether a call explains it.
    #[serde(default)]
    pub leads: Vec<Lead>,
    /// The `--add` entries the scan refused, each with its code; the others were accepted.
    #[serde(default)]
    pub additions_rejected: Vec<RejectedAddition>,
    /// The `--add` entries the scan accepted with a warning, each with its code.
    #[serde(default)]
    pub additions_warned: Vec<AdditionWarning>,
    /// What the plain-text summary warns of, for a reader of the JSON: leads left
    /// `not_explained`, and no call found where AI libraries are named. Since 1.2.0.
    #[serde(default)]
    pub warnings: Vec<ScanWarning>,
    pub tracer: TracerStep,
    /// Present when `--understand` ran: the provider, the model and what it spent.
    pub understanding: Option<UnderstandingRun>,
    /// The files of a scanned language the scan left out by its own rules, each named with its
    /// reason: `minified`, `too_large`, `parse_timeout`, `analysis_limit`, `excluded`; and the
    /// folders `--exclude` left out, as `excluded`. At most 1,000; `counts.left_out_files` and
    /// `counts.left_out_folders` count them all.
    #[serde(default)]
    pub files_left_out: Vec<FileLeftOut>,
}

/// A file the scan left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileLeftOut {
    pub path: String,
    pub reason: String,
}

/// What the scan read, and what it left out, by reason.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    /// Files scanned, by language: `python`, `javascript`, `typescript`.
    pub files_by_language: BTreeMap<String, u64>,
    pub scanned: u64,
    /// Source files of other languages, by extension (`.go`, `.java`): counted, not scanned.
    pub not_scanned: BTreeMap<String, u64>,
    /// Files left out, by reason: `test`, `env_file`, `key_file`, `too_large`, `binary`,
    /// `link`, `unreadable`, `parse_timeout`, `minified` (a `.min.` or `.bundle.` file, by its
    /// name), `analysis_limit` (its reading passed the fixed count of steps one file may take)
    /// and `excluded` (by `--exclude`).
    pub left_out_files: BTreeMap<String, u64>,
    /// Folders left out whole, by name (`node_modules`, `tests`, `.git`): never walked.
    pub left_out_folders: BTreeMap<String, u64>,
    /// The leads by `state`. Since 1.2.0.
    #[serde(default)]
    pub leads: LeadCounts,
}

/// How many leads are in each state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LeadCounts {
    pub explained_by_scan: u64,
    /// Every lead an `--add` entry explains: those a call entry explains and those a `no_calls`
    /// entry read as no model call (with `no_call` set), which the plain-text summary counts
    /// apart.
    pub explained_by_agent: u64,
    pub not_explained: u64,
}

/// A warning for a reader of the JSON: its code and its sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanWarning {
    pub code: WarningCode,
    pub message: String,
}

/// What a warning is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WarningCode {
    /// Some leads are `not_explained`: a call may hide behind them until they are read.
    LeadsNotExplained,
    /// No call was found, but AI libraries are named or files are in languages the scan does not
    /// read: the zero is not trustworthy until those are read.
    ZeroNotTrustworthy,
    /// Files are in languages the scan does not read (`counts.not_scanned`): a call in them is
    /// neither found nor counted, even beside calls found.
    LanguagesNotRead,
    /// `--understand` sent processes the model did not read: their answer failed the schema
    /// twice, or their call failed. `understanding` counts them; each process's `read_status`
    /// and `read_error` say which.
    ModelReadsFailed,
    /// A scan without `--understand` replaced a scan file that held the model's readings: they
    /// were dropped, and this file holds the code facts alone.
    ReadingsReplaced,
    /// Ollama did not give the model's context length (it is asked without the key): that the
    /// model holds the context asked for was not checked, and a cut is seen only when Ollama's
    /// count of the prompt is well under the estimate. The readings are kept.
    ContextUnchecked,
    /// Ollama gave no count of the prompt for some processes read: whether it cut them could not
    /// be checked. Their readings are kept.
    PromptUncounted,
}

/// Where a call's model comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModelRef {
    /// The code names it: a model id (letters, digits, `.`, `-`, `_`, `:`, `/`, at most 100).
    Literal(String),
    /// A setting: `os.environ["X"]`, `os.getenv("X")`, `process.env.X`.
    Setting(String),
    /// A constant of the file; `literal` when it is a string assigned once in the same file.
    Constant {
        name: String,
        literal: Option<String>,
    },
    /// A name of the file whose value the scan does not know: one read from settings or state
    /// (`model = settings.SUMMARY_MODEL`), or given more than once. The name, as written.
    Variable(String),
    Unknown,
}

/// The shape of a call's answer.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AnswerShape {
    Json,
    Label,
    Tools,
    FreeText,
    Embedding,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub shape: AnswerShape,
    /// For `json`: the top-level fields, when the schema is a Pydantic model, a zod object or a
    /// dict literal defined in the repository.
    pub fields: Option<u32>,
    /// For `label`: how many labels the `Literal`, `Enum` or zod enum allows.
    pub labels: Option<u32>,
    /// The schema's name, when it is a class or a constant.
    pub schema: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    /// How many, when the list is written out.
    pub count: Option<u32>,
    /// Whether the call forces one (`tool_choice`).
    pub forced: bool,
}

/// What the code says about a call, for the rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeFacts {
    /// A literal temperature.
    pub temperature: Option<f64>,
    /// A literal maximum output length.
    pub max_output_tokens: Option<u64>,
    pub tools: Option<Tools>,
    /// An image part is built (`image_url`, `input_image`, a base64 image block).
    pub images: bool,
    /// The call sits in a loop that feeds tool results or answers back in.
    #[serde(rename = "loop")]
    pub in_loop: bool,
    /// How many AI calls its function makes: a call bound to two libraries, with a site for
    /// each, counts once.
    pub calls_in_function: u32,
    /// The answer goes through a schema (`.parse`, `model_validate`, `zod.parse`,
    /// `with_structured_output`).
    pub validated: bool,
    /// The answer text is cut by string methods or regular expressions.
    pub string_parsed: bool,
    /// A literal timeout, as written (seconds in Python, often milliseconds in JavaScript).
    pub timeout: Option<f64>,
    /// Whether any timeout is given, literal or not: on the call, in a JavaScript call's request
    /// options (its second argument), through `with_options`, or on a client the scan sees made.
    pub timeout_set: bool,
    /// No timeout is seen, but one may be given where the scan cannot read it: a splat on the
    /// call, its request options, `with_options` or the client's constructor (`**kwargs`,
    /// `...options`), request options the scan cannot read, or a client made where the scan
    /// cannot see it (a parameter, an attribute set from one). `no_timeout` is listed only when
    /// this and `timeout_set` are both false.
    #[serde(default)]
    pub timeout_may_be_set: bool,
    /// A literal retry count.
    pub retries: Option<u64>,
    /// Retried with no limit: a `while True` around a `try`, or `@retry` with no `stop`.
    pub retries_unbounded: bool,
    /// A function parameter or a request field is put into the system prompt.
    pub user_text_in_system: bool,
}

/// One AI call in the code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallSite {
    /// Relative to the repository root, with `/`.
    pub path: String,
    /// The qualified name inside the file, or `<module>`.
    pub function: String,
    pub line: u32,
    /// Where the call's prompts go: the provider the library or the model names. For a client
    /// that speaks OpenAI's API made with a base URL, the provider of that address, `ollama`,
    /// `self-hosted` for a local or private address, `openai-compatible (base URL <host>)` for
    /// another host, or `openai-compatible (base URL from <name>)` when it comes from a setting
    /// or a variable. A client bound to one library's clients of several providers by a switch
    /// names them all: `anthropic or vertex or bedrock`. `unknown` when nothing says.
    pub provider: String,
    pub library: String,
    pub method: String,
    pub model: ModelRef,
    pub answer: Answer,
    pub stream: bool,
    /// The template hash of a plain literal system prompt, as `cledion-traces` makes it from a
    /// trace (numbers blanked, spaces collapsed, SHA-256, first 12 hex). Never the text.
    pub prompt_hash: Option<String>,
    pub facts: CodeFacts,
    /// Who found the call: the scan's catalog, or an agent's pointer to it.
    #[serde(default)]
    pub found_by: FoundBy,
    /// Whether the audit prices the call. It follows the provider its label names (`provider`),
    /// for an SDK's own client and a framework's class alike: priced for OpenAI, Azure OpenAI and
    /// an Azure AI Foundry address (`azure`), Anthropic (its `foundry` and `aws` clients too),
    /// Bedrock, Vertex AI and Gemini; `false` for another provider (`groq`, `mistral`,
    /// `together`, ...: `OpenAI` or `ChatOpenAI` pointed at Groq included), for a local server
    /// (`ollama`, `self-hosted`: a local model is left out of the price list on purpose), and for
    /// an address the kit does not know (`openai-compatible (...)`: the kit cannot tell who
    /// serves it). The rule applies to what the label names: `unknown`, a class or model the
    /// catalog cannot map to a provider, is not judged, and counts as priced.
    /// A site a switch binds to several providers is priced only when each one is. Also `false`
    /// for a call whose cost is not in tokens (audio, images, batches and the others the docs
    /// list), and for a call an `--add` entry found through a library the catalog names but does
    /// not price (`groq-sdk`, `mistralai`), through one it does not know, or with no lead
    /// (`without_lead`). The scan does not price a `false` call; once its traces are read, its
    /// cost counts when they record a cost or a model the price list holds.
    #[serde(default = "priced_by_default")]
    pub priced: bool,
    /// For a call an `--add` entry found: the entry's reason, when it gave one.
    #[serde(default)]
    pub reason: Option<String>,
    /// For a call an `--add` entry found: true when the entry explains no lead (a raw call to a
    /// provider outside the catalog, a call inside a dependency or through an SDK the catalog
    /// does not know, an app's call into a framework that holds the model call). Such a call is
    /// never priced, and the summary lists it as added without a lead, with the entry's reason.
    /// Written only when true.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub without_lead: bool,
}

fn priced_by_default() -> bool {
    true
}

/// A function called from two or more places in the scanned files: its callers are the
/// processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Wrapper {
    /// `code:<path>::<function>`.
    pub key: String,
    pub path: String,
    pub function: String,
    /// How far it is from the call: 1 when it makes the call, one more for each function between
    /// them (a wrapper it calls, or a function called from one place only), at most 5.
    pub level: u32,
    /// Every caller found.
    pub callers: u32,
    /// The callers made processes: at most 500; the rest are counted in `callers` only.
    pub listed: u32,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Task {
    Classify,
    Extract,
    Transform,
    Translate,
    Summarise,
    WriteForPerson,
    AnswerFromDocuments,
    ActWithTools,
    WriteCode,
    Embed,
    Other,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Input {
    UserText,
    Document,
    RecordFields,
    RetrievedDocuments,
    Images,
    Conversation,
    ToolResults,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Feed {
    CodeBranch,
    StoredData,
    Person,
    AnotherModelCall,
    ApiCaller,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Low,
    Medium,
    High,
}

/// The kinds of problem the logic lists.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ProblemKind {
    LargeModelSimpleTask,
    StringParsedNoSchema,
    NotValidated,
    UnboundedInput,
    NoCacheIdenticalCalls,
    RetriesUnbounded,
    NoTimeout,
    UserTextInSystem,
    HardCodedKey,
    ModelNameScattered,
    OldModel,
}

/// A problem the model saw, with its line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SeenProblem {
    pub kind: ProblemKind,
    pub line: u32,
}

/// The model's answers about one process, as it gave them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Reading {
    /// One sentence, at most 200 characters.
    pub purpose: String,
    pub task: Task,
    pub inputs: Vec<Input>,
    pub feeds: Vec<Feed>,
    pub wrong_answer_cost: Level,
    pub wrong_answer_why: String,
    pub problems: Vec<SeenProblem>,
    pub confidence: Level,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReadStatus {
    /// A model read it.
    Read,
    /// No `--understand`, or no key: the code facts alone.
    NotReadByAModel,
    /// The model's answer failed the schema twice.
    AnswerInvalid,
    /// The call failed (its code is kept in `read_error`).
    CallFailed,
    /// Past `--max-processes`.
    OverTheCap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    CanMove,
    TestFirst,
    Keep,
}

/// A rule that fired, with the facts and lines that made it fire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    pub rule: String,
    pub facts: Vec<String>,
    pub lines: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub decision: Decision,
    pub reasons: Vec<Reason>,
    /// The first candidate of `estimates.json` for the answer's shape, when it has one.
    pub candidate: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProblemSource {
    /// From the code.
    Code,
    /// From the model's reading only.
    Model,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Problem {
    pub kind: ProblemKind,
    pub path: String,
    pub line: u32,
    pub source: ProblemSource,
}

/// One AI process: a call site's function, or a caller of a wrapper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Process {
    /// `code:<path>::<function>`, the key the join makes from traces.
    pub key: String,
    pub path: String,
    pub function: String,
    /// The calls it makes: indices into `call_sites`.
    pub call_sites: Vec<u32>,
    /// For a caller of a wrapper: the wrapper's key, and the lines it calls it on.
    pub via_wrapper: Option<String>,
    pub caller_lines: Vec<u32>,
    /// True when the process was found through a wrapper, by name and import.
    pub approximate: bool,
    pub read_status: ReadStatus,
    /// The provider's error code, when the call failed.
    pub read_error: Option<String>,
    pub reading: Option<Reading>,
    /// What was cut from the code the model read, when the slice was over its cap, and each
    /// file it names that was refused, with the reason (`link` for a link on the way).
    pub slice_cut: Vec<String>,
    /// The fields where the model's reading and the code disagree, and `problem:<kind>` for a
    /// problem the code checked and did not find; the code wins.
    pub disagrees: Vec<String>,
    pub outcome: Outcome,
    pub problems: Vec<Problem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyPlace {
    pub path: String,
    pub line: u32,
    /// The detector's kind: `api_key`, `token`, `private_key`, `connection`, `password`...
    pub kind: String,
}

/// How to record one language's AI calls, with no line added to the app's code: where its
/// processes may start, which guide in the kit's repository records each library it uses, which
/// libraries no guide covers, and what to check by hand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerEntry {
    /// The file the scan takes for the start of the app, when it is sure of one. It is a guess,
    /// and never the whole app: `others`, `checks` and the step's `starts` name more. A Python
    /// file is loaded by the program its command runs (`python`, or a web app's server, such as
    /// uvicorn or gunicorn); it is not started by itself.
    pub file: Option<String>,
    /// Up to three files that may each start the app, shallowest first, when the scan is not
    /// sure of one; or the files several Node packages each start (`checks` then holds
    /// `several_processes`). Only files the repository holds, and for Node only of packages that
    /// use an AI library. A file under `examples/`, `demos/`, `scripts/`, `docs/` or a test folder
    /// is one only when no other file starts.
    pub candidates: Vec<String>,
    /// What to do, in plain sentences: how to start each process so its calls are recorded,
    /// which guide says how for each library, and which libraries no guide covers, whose calls
    /// the guides cannot be counted on to record. `libraries` holds the same, by field.
    pub line: String,
    /// Each AI library the language uses, by a call or an import, with the guide that records its
    /// calls; not those only used in a place `not_covered` names.
    #[serde(default)]
    pub libraries: Vec<TracerLibrary>,
    /// Other files that look like a start of their own (a main guard or a web app) and use an AI
    /// library, beside `file` or `candidates`: up to three, shallowest first. Each may be a
    /// process of its own.
    #[serde(default)]
    pub others: Vec<String>,
    /// What to check by hand before naming the start commands to change.
    #[serde(default)]
    pub checks: Vec<TracerCheck>,
    /// The places no guide covers yet, each with where the scan saw it. Their calls are not in
    /// `libraries` (but a cloud client's, whose provider logs the call anywhere), and no guide's
    /// command fits them.
    #[serde(default)]
    pub not_covered: Vec<TracerGap>,
    /// Start files that are build output (under a `dist/` or `build/` folder a `.gitignore`
    /// lists, or not there yet), of packages that use an AI library: the tracer goes on the
    /// command that runs them after the build.
    #[serde(default)]
    pub built: Vec<String>,
}

/// A place no guide covers yet.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerGap {
    pub what: TracerGapKind,
    /// The file that holds the call.
    pub path: String,
}

/// What no guide covers yet.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TracerGapKind {
    /// A route on the Edge runtime (`export const runtime = "edge"`): it never runs in Node.
    EdgeRuntime,
    /// A file that runs in the browser: it starts with `"use client"`, sits in a `client/` folder,
    /// in an Electron app's `renderer/` folder, or in the `src/` of a page a bundler builds (an
    /// `index.html` beside the `package.json`, and Vite, Create React App or Parcel). No
    /// server-side tracer sees its calls, and its package is no start file for them.
    Browser,
    /// A raw HTTP call (`fetch`, `axios`, `requests`, `httpx` and the like) that an `--add`
    /// entry points at: no instrumentation of an SDK sees it.
    RawHttp,
    /// `openai`, or LangChain.js over OpenAI, in an app started with tsx as CommonJS (no
    /// `"type": "module"`, and not an `.mts` or `.mjs` file): tsx loads the app's modules past the
    /// hook the OpenAI instrumentation sets on `require`, so the preload records none of those
    /// calls. In ES modules it does.
    #[serde(rename = "tsx_commonjs")]
    TsxCommonjs,
}

/// An AI library one language uses, and the guide that records its calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerLibrary {
    /// The library as `call_sites` and `leads` name it. LangChain's calls are recorded through
    /// the SDK of the provider under it, so it is named once for each guide they follow.
    pub library: String,
    /// The guide in the kit's repository that records its calls, such as
    /// `capture/guides/python-openai.md`. `null` when no guide covers it yet: the guides cannot be
    /// counted on to record its calls.
    pub guide: Option<String>,
}

/// What to check by hand in the tracer step.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TracerCheck {
    /// No file looks like a start: find the command that starts each process.
    NoStartFile,
    /// More than one process starts: a Procfile names several, several Node packages each start
    /// one, or `others` is not empty. Each one's start command gets the tracer.
    SeveralProcesses,
    /// A start file is build output (under a `dist/` or `build/` folder a `.gitignore` lists, or
    /// not there yet: `built`): the tracer goes on the command that runs it after the build.
    BuildOutput,
    /// A string holds a provider's address (a lead of kind `provider_url`): a raw HTTP call that
    /// uses it is recorded by no guide.
    ProviderAddress,
}

/// How to record the app's AI calls, by language, and the processes its Procfiles start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerStep {
    /// Present when Python holds an AI call or an import of an AI library.
    pub python: Option<TracerEntry>,
    /// Present when JavaScript or TypeScript holds an AI call or an import of an AI library.
    pub node: Option<TracerEntry>,
    /// Each process a `Procfile` of the repository starts, in its order: every one gets the
    /// tracer, not only the start file.
    #[serde(default)]
    pub starts: Vec<TracerStart>,
}

/// A process a Procfile starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerStart {
    /// The Procfile, relative to the repository root, with `/`.
    pub path: String,
    /// The process's name there, such as `web` or `worker`.
    pub name: String,
    /// The scanned file its command runs or loads, when the scan can tell. The command itself is
    /// never written: it may hold a setting's value.
    pub file: Option<String>,
}

/// What `--understand` spent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnderstandingRun {
    pub provider: String,
    pub model: String,
    pub processes_read: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// At the model's list price; `None` for a model the price table does not hold.
    pub cost_usd: Option<f64>,
    /// The address the requests went to, as the provider resolved it. Since 1.2.0.
    #[serde(default)]
    pub address: Option<String>,
    /// The hash of the plan the person approved with `--plan`: the plan sent. Since 1.2.0.
    #[serde(default)]
    pub plan: Option<String>,
    /// The processes sent to the model: those under `--max-processes`. `processes_read` of them
    /// were read; the others are counted below. Since 1.2.0 (a 1.1.0 file reads as 0).
    #[serde(default)]
    pub processes_sent: u32,
    /// Of those sent, the ones whose answer failed the schema twice (`answer_invalid`). Since
    /// 1.2.0.
    #[serde(default)]
    pub answers_invalid: u32,
    /// Of those sent, the ones whose call failed (`call_failed`), by the code each keeps in
    /// `read_error`: `auth`, `http`, `transport`, `timeout`... Since 1.2.0.
    #[serde(default)]
    pub calls_failed: BTreeMap<String, u32>,
}

impl UnderstandingRun {
    /// The reads that failed, in words, by kind: `1 answer failed the schema twice, 2 calls
    /// failed (http)`. Empty when every process sent was read.
    pub fn failures(&self) -> String {
        let mut parts = Vec::new();
        match self.answers_invalid {
            0 => {}
            1 => parts.push("1 answer failed the schema twice".to_string()),
            n => parts.push(format!("{n} answers failed the schema twice")),
        }
        for (code, n) in &self.calls_failed {
            let calls = if *n == 1 { "call" } else { "calls" };
            parts.push(format!("{n} {calls} failed ({code})"));
        }
        parts.join(", ")
    }
}

/// A place that imports an AI library: where to look for calls the scan cannot follow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Lead {
    pub path: String,
    pub line: u32,
    /// The catalog's library name (`openai`, `@anthropic-ai/sdk`), or for a library
    /// the audit does not price, its package name.
    pub library: String,
    /// Whether the audit prices the library's calls and, when calls explain the lead, each of
    /// them (`CallSite.priced`): an `openai` import whose call points at Groq is `false`, as is
    /// every `ollama` lead.
    pub priced: bool,
    pub state: LeadState,
    /// What made the lead: an import, a provider's address in a string, a read of a provider's
    /// key variable, or an import of a framework's model base type.
    #[serde(default)]
    pub kind: LeadKind,
    /// Set when an accepted `no_calls` entry explains the lead: the agent's reason, in one line,
    /// that no model call is made there. `None` for every other lead.
    #[serde(default)]
    pub no_call: Option<String>,
}

/// What made a lead.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LeadKind {
    /// An import of the library, written or dynamic.
    #[default]
    Import,
    /// A string literal holding a provider's address: a raw HTTP call may use it. Only an
    /// `--add` entry that names it explains it.
    ProviderUrl,
    /// A read of a provider's key variable (`OPENAI_API_KEY`) through `os.environ`, `os.getenv`
    /// or `process.env`, in a file with no other lead of that library: a model call may be near
    /// it. A call the scan found in the file to that library or provider explains it.
    KeyVariable,
    /// An import of a framework's model base type (LangChain's `BaseChatModel` or `Embeddings`,
    /// LlamaIndex's `LLM`), even for types only: a model object handed in from elsewhere may be
    /// called near it.
    ModelType,
}

/// What explains a lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LeadState {
    /// A call the scan found in the same file has the lead's library.
    ExplainedByScan,
    /// An accepted `--add` entry of the lead's library names it: a call entry that explains it,
    /// or a `no_calls` entry (the lead's `no_call` then holds its reason).
    ExplainedByAgent,
    NotExplained,
}

/// Who found a call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FoundBy {
    /// The scan's catalog.
    #[default]
    Scan,
    /// An accepted `--add` entry: the scan checked the call is there and read it.
    Agent,
}

/// The `--add` file: calls an agent read and points the scan at, and leads it read where no model
/// call is made. Either list may be left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Additions {
    #[serde(default)]
    pub calls: Vec<Addition>,
    /// Leads an agent opened and read, where the library is used for no model call.
    #[serde(default)]
    pub no_calls: Vec<NoCall>,
}

/// A lead an agent opened and read, where the library is used for no model call (imported for its
/// types or its errors, say): it explains the lead, and the scan shows its reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoCall {
    /// The lead's file, relative to the repository root, with `/`.
    pub path: String,
    /// The lead's line.
    pub line: u32,
    /// The line at `line` as written, trimmed at both ends. An entry whose line no longer reads
    /// so is refused `line_changed`.
    pub text: String,
    /// The lead's library, as `leads` names it.
    pub library: String,
    /// Why no model call is made there: one line, at most 200 characters.
    pub reason: String,
}

/// The list of the `--add` file an entry is in.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AdditionList {
    /// `calls`: an entry that points at a call.
    #[default]
    Calls,
    /// `no_calls`: an entry that reads a lead as no model call.
    NoCalls,
}

/// One call an agent read, and the leads it explains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Addition {
    /// Relative to the repository root, with `/`.
    pub path: String,
    /// The line the call starts on.
    pub line: u32,
    /// The line at `line` as written, trimmed at both ends. An entry whose line no longer reads
    /// so is refused `line_changed`.
    pub text: String,
    /// The callee as written, such as `self._call`.
    pub call: String,
    /// The catalog's library name (`openai`, `@anthropic-ai/sdk`, ...), or a library the catalog
    /// names but does not price, as its leads name it (`groq-sdk`, `mistralai`). With a `reason`,
    /// also a package the catalog does not know (`azure-ai-inference`, `chromadb`,
    /// `semantic-kernel`), or `other` for a raw call to a provider outside the catalog: kept, never
    /// priced, its provider `unknown`.
    pub library: String,
    /// The library's method the call reaches, such as `chat.completions.create`. One the catalog
    /// does not know reaches a model, for a library it prices, is kept with a `method_unknown`
    /// warning.
    pub method: String,
    /// The leads it explains, each `path:line`: in the call's file or a file it imports. Empty
    /// only with a `reason`: a call with no lead, kept, never priced, and marked `without_lead`.
    pub explains: Vec<String>,
    /// Why this is a model call, in one line of at most 200 characters; shown with the call.
    /// Required for an entry with no lead, or of a library the catalog does not know.
    #[serde(default)]
    pub reason: Option<String>,
}

/// An `--add` entry the scan refused: its place in the file, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RejectedAddition {
    /// The entry's index in its list (`list`), from 0.
    pub index: u32,
    pub path: String,
    pub line: u32,
    pub code: RejectionCode,
    /// The list the entry is in: `calls`, or `no_calls`.
    #[serde(default)]
    pub list: AdditionList,
    /// For `already_counted`: the call the scan found that the entry's call reaches,
    /// `path:line`.
    #[serde(default)]
    pub counted: Option<String>,
    /// For `not_walked`, when the scan found the entry's file but left it out by its rules: why,
    /// as `files_left_out` and the counts name it (`minified`, `excluded`, `analysis_limit`,
    /// `test`, `tests`, `node_modules`, a `build` or `dist` folder a `.gitignore` lists...).
    #[serde(default)]
    pub left_out: Option<String>,
}

/// An `--add` call entry the scan accepted, with a warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdditionWarning {
    /// The entry's index in `calls`, from 0.
    pub index: u32,
    pub path: String,
    pub line: u32,
    pub code: AdditionWarningCode,
    /// For `method_unknown`: the methods the catalog knows reach a model for the entry's
    /// library, as an entry writes them.
    #[serde(default)]
    pub methods: Vec<String>,
}

/// Why an accepted `--add` entry has a warning.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AdditionWarningCode {
    /// The method is not one the catalog knows reaches a model for that library: the call is
    /// kept, and the entry should be checked (a client's files, queues or uploads are no model
    /// call).
    MethodUnknown,
}

impl AdditionWarningCode {
    pub fn as_str(self) -> &'static str {
        match self {
            AdditionWarningCode::MethodUnknown => "method_unknown",
        }
    }
}

/// Why an `--add` entry was refused.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCode {
    /// The path is not a file the scan walked and read. When the scan found the file and left it
    /// out by its rules, `left_out` says why.
    NotWalked,
    /// No call with that callee starts on that line.
    NoMatchingCall,
    /// A call with that callee starts on that line (for a `no_calls` entry, a lead is on it), but
    /// the line, trimmed, is not the entry's `text`: the code changed since the entry was written.
    LineChanged,
    /// The library is not one the catalog knows, and the entry gives no `reason`; or it is not a
    /// package name (1 to 100 characters of letters, digits, `@`, `/`, `.`, `_` and `-`).
    LibraryUnknown,
    /// The method is not 1 to 64 characters of letters, digits, `_` and `.`.
    MethodInvalid,
    /// A reference in `explains` is not a lead, or there is none and the entry gives no
    /// `reason`; for a `no_calls` entry, no lead is on its line.
    LeadNotFound,
    /// No lead it explains has its library; or its call is another family's (as the catalog
    /// knows it, or as the first accepted entry naming an import on it says) and it names more
    /// than addresses; for a `no_calls` entry, the lead on its line is of another library.
    LibraryMismatch,
    /// A `no_calls` entry's reason (or a call entry's, when it gives one) is empty, over 200
    /// characters, or holds a line break or another control character.
    ReasonInvalid,
    /// A lead it explains is neither in the call's file nor in a file that file imports.
    LeadOutOfReach,
    /// Its call is a call of a function whose model call the scan found (a wrapper): the call is
    /// counted there already, named in `counted`.
    AlreadyCounted,
}

impl RejectionCode {
    pub fn as_str(self) -> &'static str {
        match self {
            RejectionCode::NotWalked => "not_walked",
            RejectionCode::NoMatchingCall => "no_matching_call",
            RejectionCode::LineChanged => "line_changed",
            RejectionCode::LibraryUnknown => "library_unknown",
            RejectionCode::MethodInvalid => "method_invalid",
            RejectionCode::LeadNotFound => "lead_not_found",
            RejectionCode::LibraryMismatch => "library_mismatch",
            RejectionCode::ReasonInvalid => "reason_invalid",
            RejectionCode::LeadOutOfReach => "lead_out_of_reach",
            RejectionCode::AlreadyCounted => "already_counted",
        }
    }
}
