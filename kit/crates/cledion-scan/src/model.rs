//! `scan/<name>.json`: what the scan found in one repository, what a model said about each
//! process, and what the rules decided. Strict and versioned, like every file of the kit. The
//! contract with the tracer and the join is [`ScanFile`]'s description, so the schema carries it.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const SCAN_KIND: &str = "cledion.audit_scan";
pub const SCAN_VERSION: &str = "1.1.0";
/// What the schemas allow in `schema_version`: a whole version of major 1.
pub const VERSION_PATTERN: &str = r"^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$";

/// The scan of one repository.
///
/// The contract with the tracer and the join:
///
/// - A process's key is `code:<path>::<function>`. `path` is relative to the repository root,
///   with `/` separators. `function` is the qualified name inside the file: `Class.method`,
///   `function`, `outer.<locals>.inner` for a nested Python function, or `<module>` for code at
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
    /// The repository folder's name.
    pub repository: String,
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
    pub tracer: TracerStep,
    /// Present when `--understand` ran: the provider, the model and what it spent.
    pub understanding: Option<UnderstandingRun>,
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
    /// `link`, `unreadable`, `parse_timeout`.
    pub left_out_files: BTreeMap<String, u64>,
    /// Folders left out whole, by name (`node_modules`, `tests`, `.git`): never walked.
    pub left_out_folders: BTreeMap<String, u64>,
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
    /// How many AI calls its function makes.
    pub calls_in_function: u32,
    /// The answer goes through a schema (`.parse`, `model_validate`, `zod.parse`,
    /// `with_structured_output`).
    pub validated: bool,
    /// The answer text is cut by string methods or regular expressions.
    pub string_parsed: bool,
    /// A literal timeout, as written (seconds in Python, often milliseconds in JavaScript).
    pub timeout: Option<f64>,
    /// Whether any timeout is given, literal or not.
    pub timeout_set: bool,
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
    /// 1: it makes the call; 2: it calls a wrapper.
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

/// Where to add the tracer's one line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerEntry {
    /// The file the scan believes starts the app, when it is sure of one.
    pub file: Option<String>,
    /// Up to three candidates, when it is not sure.
    pub candidates: Vec<String>,
    /// The line to add.
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TracerStep {
    pub python: Option<TracerEntry>,
    pub node: Option<TracerEntry>,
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
    /// Whether the audit prices the library's calls.
    pub priced: bool,
    pub state: LeadState,
    /// What made the lead: an import, or a provider's address in a string.
    #[serde(default)]
    pub kind: LeadKind,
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
}

/// What explains a lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LeadState {
    /// A call the scan found in the same file has the lead's library.
    ExplainedByScan,
    /// An accepted `--add` entry of the lead's library names it.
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

/// The `--add` file: calls an agent read and points the scan at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Additions {
    pub calls: Vec<Addition>,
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
    /// The catalog's library name (`openai`, `@anthropic-ai/sdk`, ...).
    pub library: String,
    /// The library's method the call reaches, such as `chat.completions.create`.
    pub method: String,
    /// The leads it explains, each `path:line`.
    pub explains: Vec<String>,
}

/// An `--add` entry the scan refused: its place in the file, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RejectedAddition {
    /// The entry's index in `calls`, from 0.
    pub index: u32,
    pub path: String,
    pub line: u32,
    pub code: RejectionCode,
}

/// Why an `--add` entry was refused.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCode {
    /// The path is not a file the scan walked and read.
    NotWalked,
    /// No call with that callee starts on that line.
    NoMatchingCall,
    /// A call with that callee starts on that line, but the line, trimmed, is not the entry's
    /// `text`: the code changed since the entry was written.
    LineChanged,
    /// The library is not one the catalog knows.
    LibraryUnknown,
    /// The method is not 1 to 64 characters of letters, digits, `_` and `.`.
    MethodInvalid,
    /// A reference in `explains` is not a lead, or there is none.
    LeadNotFound,
    /// No lead it explains has its library; or the catalog knows the call it points at as a call
    /// of another family.
    LibraryMismatch,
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
        }
    }
}
