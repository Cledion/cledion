//! One file read: its imports and assignments, its functions, its schema classes, its AI calls
//! with their code facts, and the string literals a secret detector flags (place and kind only).

use std::collections::{HashMap, HashSet};

use tree_sitter::{Node, Tree};

use crate::catalog::{self, Family, Hit};
use crate::model::{
    Answer, AnswerShape, CallSite, CodeFacts, FoundBy, KeyPlace, LeadKind, ModelRef, Tools,
};
use crate::syntax::{end_line, field, fields, kids, line, number, plain_string, text, unwrap};
use crate::walk::Lang;

mod reads;
use reads::Elsewhere;

/// Deeper than this, a tree is not walked further (a generated file of nested expressions).
const MAX_DEPTH: u32 = 1500;
/// The most steps one resolution of an expression takes.
const RES_STEPS: u32 = 2000;
/// A name given more values than this in one file is followed only through the value nearest
/// its use, in its function and at the top level, never through every value.
const MAX_VALUES_FOLLOWED: usize = 64;
/// The nodes that make a function: a name's value inside one belongs to it.
const FUNCTION_KINDS: [&str; 8] = [
    "function_definition",
    "function_declaration",
    "generator_function_declaration",
    "method_definition",
    "arrow_function",
    "function_expression",
    "function",
    "lambda",
];
/// The kinds of node a class is: Python's, JavaScript's and TypeScript's (an abstract one too).
const CLASS_KINDS: [&str; 4] = [
    "class_definition",
    "class_declaration",
    "abstract_class_declaration",
    "class",
];
/// A model id: letters, digits, `.`, `-`, `_`, `:`, `/`, at most 100 characters.
pub fn model_id_shaped(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '/'))
}

/// A schema found in a file: a Pydantic model, a `TypedDict`, an `Enum`, or a zod constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaDef {
    pub name: String,
    pub kind: SchemaKind,
    /// Its first and last line, for the slice.
    pub lines: (u32, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaKind {
    /// Its top-level fields; `label` when it has one field whose type is a `Literal`, an enum
    /// (to be looked up) or a zod enum.
    Model { fields: u32, label: Option<LabelOf> },
    /// An `Enum` and how many members it has.
    Enum { members: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelOf {
    Count(u32),
    /// An enum class, by name.
    Enum(String),
}

/// What a schema expression came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaEval {
    Fields {
        fields: u32,
        label: Option<LabelOf>,
        name: Option<String>,
    },
    /// A class or constant the file does not define: looked up across the repository.
    Named(String),
    Unknown,
}

/// A function the file defines.
#[derive(Debug, Clone)]
pub struct FuncDef {
    pub qualname: String,
    pub name: String,
    /// The class it is a method of, when it is one.
    pub class: Option<String>,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: u32,
    pub end_line: u32,
}

/// A call site with what the slice and the rules need beyond the record.
#[derive(Debug, Clone)]
pub struct SiteOut {
    pub site: CallSite,
    /// A schema to look up across the repository.
    pub schema: Option<SchemaEval>,
    /// The enclosing function's bytes and lines (the whole file for `<module>`).
    pub func_bytes: (usize, usize),
    pub func_lines: (u32, u32),
    pub call_lines: (u32, u32),
    /// The call's first byte and its end: the sites read from one call share both. An inner and
    /// an outer call (`f(a)(b)`) share the first only.
    pub call_byte: usize,
    pub call_end: usize,
    /// The function's simple name and its class, for finding its callers.
    pub func_name: String,
    pub func_class: Option<String>,
    /// Lines after the call that use its answer.
    pub use_lines: Vec<u32>,
    /// A prompt template file the function names, relative to the repository when found.
    pub prompt_files: Vec<String>,
    /// The lines of a system prompt written outside the function, in the same file.
    pub prompt_lines: Option<(u32, u32)>,
    /// The schema's class or constant name, for the slice.
    pub schema_name: Option<String>,
    /// The model literal, for counting where a model id is written.
    pub model_literal: Option<String>,
    /// The line the model literal is written on: a model id counts once per place, among the
    /// sites kept.
    pub model_line: Option<u32>,
    /// The `--add` entry that pointed at the call, when the catalog did not know it.
    pub from_addition: Option<usize>,
    /// The file that made the call's client, when it was imported from another module.
    pub client_from: Option<String>,
    /// The provider of each client class the call is made on, before a base URL names where
    /// its prompts go (`openai` for LangChain's `ChatOpenAI` pointed at Groq), one per binding:
    /// the SDK its calls go through, which the tracer's guide follows.
    pub class_providers: Vec<String>,
}

/// An import of an AI library: a lead, with its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeadOut {
    pub line: u32,
    pub library: &'static str,
    pub priced: bool,
    pub kind: LeadKind,
    /// The provider a LangChain provider package talks to (`langchain_openai`): the tracer step
    /// follows it. None for every other lead.
    pub provider: Option<&'static str>,
}

/// An `--add` entry for this file, its library checked: the call it points at, and how the scan
/// reads it.
#[derive(Debug, Clone)]
pub struct PointedCall {
    /// The line the call starts on.
    pub line: u32,
    /// The callee as written, whitespace removed.
    pub call: String,
    pub family: Family,
    pub library: &'static str,
    /// The provider the catalog gives the library, when it fixes one.
    pub provider: Option<&'static str>,
    pub method: String,
    /// Whether the audit prices the library's calls.
    pub priced: bool,
    /// The entry's reason, when it gives one, trimmed.
    pub reason: Option<String>,
    /// The entry's own library name, when the catalog does not know it (read as `other`): the
    /// call keeps that name.
    pub package: Option<String>,
    /// The entry explains no lead: the call is kept, never priced, and marked so.
    pub without_lead: bool,
}

/// One file's findings.
#[derive(Debug, Default)]
pub struct FileOut {
    pub sites: Vec<SiteOut>,
    pub functions: Vec<FuncDef>,
    pub schemas: Vec<SchemaDef>,
    pub keys: Vec<KeyPlace>,
    /// The `--add` entries on a call the catalog knows, with the family it read the call as.
    pub scan_families: Vec<(usize, Family)>,
    /// `if __name__ == "__main__"`.
    pub main_guard: bool,
    /// A FastAPI or Flask app is made here.
    pub web_app: bool,
    /// The imports of AI libraries.
    pub leads: Vec<LeadOut>,
    /// The tracing the file shows the app may already have, by [`catalog::tracing_tool`]'s
    /// names: an import of its package, or LangSmith's setting.
    pub tracing: Vec<&'static str>,
    /// The `--add` entries that matched a call, by index, and who found the call.
    pub pointed: Vec<(usize, FoundBy)>,
    /// The same entries, by index, with the line their call starts on as written, trimmed at
    /// both ends: the checks compare it with the entry's `text`.
    pub pointed_lines: Vec<(usize, String)>,
    /// The AI clients (or functions) the file makes at its top level, by the name another
    /// module imports them by (`default` for a default export), with the path each resolves to
    /// here (`openai.default()`).
    pub exports: Vec<(String, String)>,
    /// The names the file imports: local name, the module as written, and the member taken
    /// (`None` for a whole module).
    pub imported_names: Vec<(String, String, Option<String>)>,
    /// The functions the file defines at its top level that return an AI client (factories),
    /// by name, with the path of the client they return (`bedrock-runtime()`).
    pub factories: Vec<(String, String)>,
    /// The names this JavaScript or TypeScript file re-exports from another module
    /// (`export { x as y } from "./m"`, `export * from "./m"`): the name it exports (`*` for
    /// all), the module as written, and the name there (`*` for all).
    pub re_exports: Vec<(String, String, String)>,
    /// The timeout each exported client's constructor gives, by the name `exports` gives it.
    pub export_timeouts: Vec<(String, ClientTimeout)>,
    /// The walk ran past the file's steps and stopped: what it found is not whole.
    pub over_steps: bool,
}

/// What a client's constructor says of a timeout, carried with the client to the modules that
/// import it.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ClientTimeout {
    /// The constructor sets one.
    pub set: bool,
    /// Its value, when it is a number.
    pub value: Option<f64>,
    /// The constructor takes a splat that may carry one.
    pub may_be_set: bool,
}

impl ClientTimeout {
    /// No constructor seen: the timeout, if any, is given where the scan cannot read it.
    pub fn unseen() -> ClientTimeout {
        ClientTimeout {
            may_be_set: true,
            ..ClientTimeout::default()
        }
    }
}

/// What a client's base URL is made of, as far as the scan reads it.
#[derive(Debug, Default)]
struct BaseUrl {
    /// The first address written in it.
    address: Option<String>,
    /// The setting it reads (`os.environ["X"]`, `process.env.X`).
    setting: Option<String>,
    /// The names it goes through (`base_url`, `self.config.base_url`), outermost first.
    names: Vec<String>,
    /// The name read before an address it falls back to (`settings.base_url or "http://..."`,
    /// `base_url or "https://..."` with `base_url=None`): the address is only a default.
    fallback_of: Option<String>,
}

impl BaseUrl {
    /// Keeps a plain name: letters, digits, `_`, `$` and `.`, at most 80 characters.
    fn name(&mut self, name: &str) {
        let plain = !name.is_empty()
            && name.len() <= 80
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.'));
        if plain {
            self.names.push(name.to_string());
        }
    }
}

/// An enclosing scope while walking.
struct Scope<'t> {
    is_class: bool,
    name: String,
    node: Option<Node<'t>>,
    params: Vec<String>,
    loops: Vec<Node<'t>>,
    tries: Vec<Node<'t>>,
    decorators: String,
}

/// What an expression resolves to: a path from an import, the call that built the object, and
/// the calls chained after it (`with_structured_output`, `bind_tools`).
#[derive(Debug, Clone)]
struct Res<'t> {
    path: String,
    ctor: Option<Node<'t>>,
    chain: Vec<Node<'t>>,
}

/// A call's arguments: positional, named (Python keywords or a JavaScript options object).
#[derive(Debug, Default, Clone)]
struct Args<'t> {
    positional: Vec<Node<'t>>,
    named: Vec<(String, Node<'t>)>,
    /// `**kwargs`, `*args` or `...options`: more may be passed than the scan sees.
    spread: bool,
    /// A splat that may pass a named argument: `**kwargs`, or `...args` in a JavaScript call's
    /// arguments (`*args` passes positional ones only).
    named_splat: bool,
    /// A spread in the JavaScript options object read as the named arguments (`{ ...params }`).
    body_spread: bool,
}

impl<'t> Args<'t> {
    fn get(&self, name: &str) -> Option<Node<'t>> {
        self.named.iter().find(|(n, _)| n == name).map(|(_, v)| *v)
    }

    fn any(&self, names: &[&str]) -> Option<Node<'t>> {
        names.iter().find_map(|n| self.get(n))
    }
}

/// Where a call found in the second pass points: a function or method of this file, or of a
/// module it imports (the module as written; the graph finds its file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRef {
    Local {
        class: Option<String>,
        name: String,
    },
    Module {
        module: String,
        class: Option<String>,
        name: String,
    },
    /// A method called on what a function returns, when the scan cannot read the object's
    /// class (`provider = get_provider(name)` then `provider.reply()`, or
    /// `self.llm = Factory.create(config)` then `self.llm.reply()`): the method of that name of
    /// any class, when `factory` is a function of the repository.
    Returned {
        factory: Box<TargetRef>,
        name: String,
    },
}

/// A call to a function the scan looks for, with its caller.
#[derive(Debug, Clone)]
pub struct CallRef {
    pub target: TargetRef,
    /// The caller's qualified name and class.
    pub function: String,
    pub class: Option<String>,
    pub line: u32,
    pub end_line: u32,
    /// The call's first byte and its end.
    pub call_bytes: (usize, usize),
    pub func_lines: (u32, u32),
    /// Lines after the call that use what it returns.
    pub use_lines: Vec<u32>,
}

/// A function of the file, for finding the one a node is in: its bytes, its node's id, and the
/// function it is in (its place in the list).
#[derive(Debug, Clone, Copy)]
struct FnSpan {
    start: usize,
    end: usize,
    id: usize,
    parent: Option<usize>,
}

pub struct Analyzer<'t> {
    lang: Lang,
    src: &'t str,
    rel: &'t str,
    tree: &'t Tree,
    /// Local name → resolved path (`openai.OpenAI`, `@ai-sdk/openai.openai`).
    imports: HashMap<String, String>,
    /// Local name → the module as written, and the member taken from it (none for a module or
    /// namespace import).
    import_src: HashMap<String, (String, Option<String>)>,
    /// Top-level functions and classes the file defines.
    local_functions: HashSet<String>,
    local_classes: HashSet<String>,
    /// In the second pass: the function names looked for, and the calls found.
    targets: Option<&'t HashSet<String>>,
    refs: Vec<CallRef>,
    /// Name (`client`, `self.client`) → the values assigned to it, anywhere in the file. A class's
    /// own field (a Python class attribute, a JavaScript class field) is also `<Class>.<name>`.
    assigns: HashMap<String, Vec<Node<'t>>>,
    /// A class's field (`self.client`, `<Class>.client`) → the types it is declared with: a Python
    /// annotation in the class's body (`client: AsyncOpenAI`, a pydantic model's or a
    /// dataclass's field), a TypeScript field's type, or a constructor's parameter property
    /// (`constructor(private readonly openai: OpenAI)`).
    typed_fields: HashMap<String, Vec<Node<'t>>>,
    /// Imports of types only, one a library, held back: the file's only import of a library is
    /// a lead all the same (`run`).
    held_leads: Vec<LeadOut>,
    /// Each class of the file → the classes it names as its bases (their last name): the classes
    /// whose fields it may take (`lineage`).
    class_bases: HashMap<String, Vec<String>>,
    out: FileOut,
    /// Calls already taken as sites (a method chain is visited once per node).
    seen: HashSet<usize>,
    /// This file's `--add` entries, by their index in the file given, for the first pass.
    pointed: &'t [(usize, PointedCall)],
    /// The entries by the line their call starts on and their callee: each group's places in
    /// `pointed`, in the file's order. The entries of a group point at the same call.
    groups: HashMap<(u32, String), Vec<usize>>,
    /// Each entry's group, by its index in the file given.
    group_of: HashMap<usize, (u32, String)>,
    /// The groups already matched to a call: only the first call on a line counts.
    matched: HashSet<(u32, String)>,
    /// Names this file imports that another module makes a client of: local name → the path
    /// the client resolves to there, that module's file, and what its constructor there says of
    /// a timeout.
    clients: HashMap<String, SharedClient>,
    /// The functions and methods the file defines, by their simple name.
    fn_defs: HashMap<String, Vec<Node<'t>>>,
    /// The steps left to the resolution under way.
    steps: std::cell::Cell<u32>,
    /// The steps left to the reading of the whole file (nodes walked and resolution steps); none
    /// for no limit. At zero the walk stops and the file is `over_steps`.
    file_steps: std::cell::Cell<Option<u64>>,
    /// The file's functions in the order they start, for the one a node is in.
    fns: Vec<FnSpan>,
    /// Name → the values given to it at the top level, in the order they are written.
    top_values: HashMap<String, Vec<Node<'t>>>,
    /// Names read as one of their values only, while the bindings of a callee are read.
    pinned: std::cell::RefCell<HashMap<String, Node<'t>>>,
    /// The class whose method holds the call being read: `self.m()` is read as its own `m`
    /// first, as a subclass overrides its base's.
    self_class: std::cell::RefCell<Option<String>>,
    /// The route names given to handlers so far (`POST /summarize`): a second handler of the
    /// same route gets its line.
    routes: HashSet<String>,
}

/// A client another module of the repository makes, as a module that imports it reads it: the
/// path the client resolves to there, that module's file, what its constructor there says of a
/// timeout, and whether the imported name is a function that returns the client (a factory)
/// rather than the client.
#[derive(Debug, Clone, PartialEq)]
pub struct SharedClient {
    pub path: String,
    pub file: String,
    pub timeout: ClientTimeout,
    pub factory: bool,
}

fn py(lang: Lang) -> bool {
    lang.is_python()
}

/// A callee as written, for matching an entry's `call`: whitespace between tokens dropped,
/// whitespace inside a string literal kept (`handlers["chat v2"]` is not `handlers["chatv2"]`).
pub fn callee_key(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in text.chars() {
        match quote {
            Some(q) => {
                out.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None if c.is_whitespace() => {}
            None => {
                if matches!(c, '"' | '\'' | '`') {
                    quote = Some(c);
                }
                out.push(c);
            }
        }
    }
    out
}

impl<'t> Analyzer<'t> {
    pub fn new(lang: Lang, src: &'t str, rel: &'t str, tree: &'t Tree) -> Analyzer<'t> {
        Analyzer {
            lang,
            src,
            rel,
            tree,
            imports: HashMap::new(),
            import_src: HashMap::new(),
            local_functions: HashSet::new(),
            local_classes: HashSet::new(),
            targets: None,
            refs: Vec::new(),
            assigns: HashMap::new(),
            typed_fields: HashMap::new(),
            held_leads: Vec::new(),
            class_bases: HashMap::new(),
            out: FileOut::default(),
            seen: HashSet::new(),
            pointed: &[],
            groups: HashMap::new(),
            group_of: HashMap::new(),
            matched: HashSet::new(),
            clients: HashMap::new(),
            fn_defs: HashMap::new(),
            steps: std::cell::Cell::new(RES_STEPS),
            file_steps: std::cell::Cell::new(None),
            fns: Vec::new(),
            top_values: HashMap::new(),
            pinned: std::cell::RefCell::new(HashMap::new()),
            self_class: std::cell::RefCell::new(None),
            routes: HashSet::new(),
        }
    }

    /// The steps the reading of this file may take (each node walked, each step of resolving a
    /// name): past them, the walk stops and the file is reported `over_steps`. A count, so the
    /// result never depends on the machine or its load.
    pub fn with_steps(mut self, steps: u64) -> Analyzer<'t> {
        self.file_steps = std::cell::Cell::new(Some(steps));
        self
    }

    /// Takes one step of the file's; false once none is left.
    fn step(&self) -> bool {
        match self.file_steps.get() {
            None => true,
            Some(0) => false,
            Some(n) => {
                self.file_steps.set(Some(n - 1));
                true
            }
        }
    }

    fn out_of_steps(&self) -> bool {
        self.file_steps.get() == Some(0)
    }

    /// The names this file imports that another module of the repository makes a client of:
    /// local name → the client as made there (`SharedClient`). Read as the client, or, for a
    /// factory, as a function returning it.
    pub fn with_clients(mut self, clients: &HashMap<String, SharedClient>) -> Analyzer<'t> {
        self.clients = clients.clone();
        self
    }

    /// The `--add` entries for this file, for the first pass (`run`).
    pub fn with_pointed(mut self, pointed: &'t [(usize, PointedCall)]) -> Analyzer<'t> {
        self.pointed = pointed;
        for (at, (i, p)) in pointed.iter().enumerate() {
            let key = (p.line, p.call.clone());
            self.groups.entry(key.clone()).or_default().push(at);
            self.group_of.insert(*i, key);
        }
        self
    }

    /// The second pass: the calls to functions named in `names`, resolved by name and import.
    /// Past the file's steps, the calls found before them.
    pub fn calls_to(mut self, names: &'t HashSet<String>) -> Vec<CallRef> {
        let root = self.tree.root_node();
        self.gather(root);
        self.targets = Some(names);
        let mut scopes = vec![Scope {
            is_class: false,
            name: String::new(),
            node: None,
            params: Vec::new(),
            loops: Vec::new(),
            tries: Vec::new(),
            decorators: String::new(),
        }];
        self.visit(root, &mut scopes, 0);
        self.refs
    }

    /// Records the top-level definitions of the file.
    fn locals(&mut self, root: Node<'t>) {
        for top in kids(root) {
            let mut n = top;
            // `export function f`, `export default class C`, `@decorator def f`.
            while matches!(n.kind(), "export_statement" | "decorated_definition") {
                match field(n, "declaration").or_else(|| field(n, "definition")) {
                    Some(d) => n = d,
                    None => break,
                }
            }
            match n.kind() {
                "function_definition"
                | "function_declaration"
                | "generator_function_declaration" => {
                    if let Some(name) = field(n, "name") {
                        self.local_functions.insert(self.t(name).to_string());
                    }
                }
                "class_definition" | "class_declaration" => {
                    if let Some(name) = field(n, "name") {
                        self.local_classes.insert(self.t(name).to_string());
                    }
                }
                "lexical_declaration" | "variable_declaration" => {
                    for d in kids(n)
                        .into_iter()
                        .filter(|k| k.kind() == "variable_declarator")
                    {
                        if let (Some(name), Some(v)) = (field(d, "name"), field(d, "value")) {
                            if matches!(
                                v.kind(),
                                "arrow_function" | "function_expression" | "function"
                            ) {
                                self.local_functions.insert(self.t(name).to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The second pass's record of one call, when it names a function looked for.
    fn on_ref(&mut self, call: Node<'t>, scopes: &[Scope<'t>]) {
        let Some(names) = self.targets else {
            return;
        };
        let Some(f) = field(call, "function").or_else(|| field(call, "constructor")) else {
            return;
        };
        let f = unwrap(f);
        let class_here = scopes
            .iter()
            .rev()
            .find(|s| s.is_class)
            .map(|s| s.name.clone());
        let target = match f.kind() {
            "identifier" => {
                let name = self.t(f);
                if self.local_functions.contains(name) {
                    names.contains(name).then(|| TargetRef::Local {
                        class: None,
                        name: name.to_string(),
                    })
                } else {
                    match self.import_src.get(name) {
                        Some((m, Some(member))) if names.contains(member.as_str()) => {
                            Some(TargetRef::Module {
                                module: m.clone(),
                                class: None,
                                name: member.clone(),
                            })
                        }
                        _ => None,
                    }
                }
            }
            "attribute" | "member_expression" => {
                let (Some(obj), Some(prop)) = (
                    field(f, "object"),
                    field(f, "attribute").or_else(|| field(f, "property")),
                ) else {
                    return;
                };
                let name = self.t(prop).to_string();
                if !names.contains(&name) {
                    return;
                }
                // A parameter typed with the class: `def answer(helper: Assistant)`.
                self.typed_parameter(obj, scopes)
                    .and_then(|c| self.target_of_class(&c, name.clone()))
                    .or_else(|| self.target_of_object(obj, name, class_here, call))
            }
            _ => None,
        };
        let Some(target) = target else {
            return;
        };
        // A method of what a function returns: not when the call is one of an AI library's.
        if matches!(target, TargetRef::Returned { .. })
            && self
                .callee_path(call)
                .is_some_and(|p| catalog::classify(self.lang, &p).is_some())
        {
            return;
        }
        let (function, class) = self.qualname(scopes);
        // A function calling itself is not a caller.
        let calls_itself = match &target {
            TargetRef::Local { class: c, name } => {
                let own = match c {
                    Some(c) => format!("{c}.{name}"),
                    None => name.clone(),
                };
                own == function
            }
            TargetRef::Module { .. } | TargetRef::Returned { .. } => false,
        };
        if calls_itself {
            return;
        }
        let func_node = scopes
            .iter()
            .rev()
            .find(|s| !s.is_class)
            .and_then(|s| s.node);
        let (func_bytes, func_lines) = match func_node {
            Some(fnode) => (
                (fnode.start_byte(), fnode.end_byte()),
                (line(fnode), end_line(fnode)),
            ),
            None => ((0, self.src.len()), (1, end_line(self.tree.root_node()))),
        };
        let (_, use_lines) = self.uses(call, func_bytes);
        self.refs.push(CallRef {
            target,
            function,
            class,
            line: line(call),
            end_line: end_line(call),
            call_bytes: (call.start_byte(), call.end_byte()),
            func_lines,
            use_lines,
        });
    }

    /// The class `obj` is typed with, when it is a parameter of the innermost function whose type
    /// names one class: `helper: Assistant`, `helper: "Assistant"`, `Optional[Assistant]`,
    /// `Assistant | None`, `helper: Assistant | undefined`.
    fn typed_parameter(&self, obj: Node<'t>, scopes: &[Scope<'t>]) -> Option<String> {
        let obj = unwrap(obj);
        if obj.kind() != "identifier" {
            return None;
        }
        let name = self.t(obj);
        let f = scopes.iter().rev().find(|s| !s.is_class)?.node?;
        self.parameter_class(f, name)?
    }

    /// For a parameter `name` of the function `f`: `Some` of the class its type names (`None`
    /// inside when it has no such type); `None` when `f` has no parameter of that name.
    fn parameter_class(&self, f: Node<'t>, name: &str) -> Option<Option<String>> {
        let params = field(f, "parameters").or_else(|| field(f, "parameter"))?;
        if params.kind() == "identifier" {
            return (self.t(params) == name).then_some(None);
        }
        for p in kids(params) {
            let (n, ty) = match p.kind() {
                "typed_parameter" => (
                    kids(p).into_iter().find(|k| k.kind() == "identifier"),
                    field(p, "type"),
                ),
                "typed_default_parameter" => (field(p, "name"), field(p, "type")),
                "required_parameter" | "optional_parameter" => {
                    (field(p, "pattern"), field(p, "type"))
                }
                "identifier" => (Some(p), None),
                "default_parameter" | "assignment_pattern" => {
                    (field(p, "name").or_else(|| field(p, "left")), None)
                }
                _ => continue,
            };
            if n.is_some_and(|n| self.t(n) == name) {
                return Some(ty.and_then(|ty| class_of_annotation(self.t(ty))));
            }
        }
        None
    }

    /// The client a parameter is, when its type names an AI library's client class the file
    /// imports: `client: AsyncOpenAI`, `claude: Optional[Anthropic]`, `client: "Anthropic"`,
    /// `client: anthropic.Anthropic`, `client: OpenAI | undefined`. Found from the innermost
    /// function around `ident` that has a parameter of its name.
    fn typed_client(&self, ident: Node<'t>) -> Option<Res<'t>> {
        let name = self.t(ident);
        let mut up = ident.parent();
        let class = loop {
            let p = up?;
            if is_function(p) {
                if let Some(found) = self.parameter_class(p, name) {
                    break found?;
                }
            }
            up = p.parent();
        };
        self.client_of_class(&class)
    }

    /// The client an object of the class a type names is, when that class is an AI library's
    /// client class the file imports (`AsyncOpenAI`, `anthropic.Anthropic`): a client the scan
    /// did not see made.
    fn client_of_class(&self, class: &str) -> Option<Res<'t>> {
        let (root, rest) = match class.split_once('.') {
            Some((r, rest)) => (r, format!(".{rest}")),
            None => (class, String::new()),
        };
        let path = format!("{}{rest}()", self.imports.get(root)?);
        self.client_of(path.clone())?;
        Some(Res {
            path,
            ctor: None,
            chain: Vec::new(),
        })
    }

    /// What a class's field is, where `in_class` says which classes' declarations count: a type
    /// it is declared with that names an AI library's client class (`client: AsyncOpenAI`, a
    /// TypeScript constructor's `private readonly openai: OpenAI`), or else, unless `properties`
    /// is false, the client a property of its name returns.
    fn declared(
        &self,
        key: &str,
        prop: &str,
        in_class: &dyn Fn(Node<'t>) -> bool,
        properties: bool,
        depth: u32,
        visiting: &mut Vec<String>,
    ) -> Option<Res<'t>> {
        let typed = self.typed_fields.get(key).and_then(|types| {
            types
                .iter()
                .filter(|t| in_class(**t))
                .filter_map(|t| class_of_annotation(self.t(*t)))
                .find_map(|c| self.client_of_class(&c))
        });
        if typed.is_some() || !properties {
            return typed;
        }
        self.property_client(prop, in_class, depth, visiting)
    }

    /// The client a property returns (`@property` or `@cached_property` in Python, a `get`
    /// accessor in JavaScript), read as `self.<name>`: one of its `return`s that is a client.
    fn property_client(
        &self,
        name: &str,
        in_class: &dyn Fn(Node<'t>) -> bool,
        depth: u32,
        visiting: &mut Vec<String>,
    ) -> Option<Res<'t>> {
        let defs = self.fn_defs.get(name)?;
        if defs.len() > 16 {
            return None;
        }
        let key = format!("{name} property");
        if visiting.contains(&key) {
            return None;
        }
        visiting.push(key);
        let found = defs
            .iter()
            .copied()
            .filter(|d| in_class(*d) && self.is_property(*d))
            .find_map(|d| {
                returns_of(d)
                    .into_iter()
                    .filter_map(|v| self.res(v, depth + 1, visiting))
                    .find(|r| self.is_client(&r.path))
            });
        visiting.pop();
        found
    }

    /// Whether a function is a property: decorated `@property` or `@cached_property` (also
    /// `functools.cached_property`), or a JavaScript `get` accessor.
    fn is_property(&self, d: Node<'t>) -> bool {
        if py(self.lang) {
            let Some(decorated) = d.parent().filter(|p| p.kind() == "decorated_definition") else {
                return false;
            };
            kids(decorated)
                .into_iter()
                .filter(|k| k.kind() == "decorator")
                .any(|k| {
                    let name = self.t(k).trim_start_matches('@').trim();
                    let last = name.rsplit('.').next().unwrap_or(name);
                    matches!(last, "property" | "cached_property")
                })
        } else {
            let mut cursor = d.walk();
            let getter = d.kind() == "method_definition"
                && d.children(&mut cursor)
                    .any(|c| !c.is_named() && c.kind() == "get");
            getter
        }
    }

    /// What `self.<prop>` (or `this.<prop>`, `cls.<prop>`) is where `at` reads it: the values the
    /// class around `at` gives it; else that class's declaration of it (a field typed with an AI
    /// client class, a property returning one); else the values of a class it names as a base in
    /// the file, then such a class's declaration. A value the scan reads as no AI client
    /// (`Field(default=None)`) gives way to the class's own declaration. Another class of the
    /// file gives it nothing: a Twilio class's `self.client` is never the Anthropic client a
    /// class beside it declares.
    fn self_member(
        &self,
        key: &str,
        prop: &str,
        depth: u32,
        visiting: &mut Vec<String>,
        at: Node<'t>,
    ) -> Option<Res<'t>> {
        let class = class_name_of(at, self.src);
        let own = |n: Node<'t>| class.is_some() && class_name_of(n, self.src) == class;
        let related = self.related_to(class.as_deref());
        let own_values = self
            .assigns
            .get(key)
            .is_some_and(|values| values.iter().any(|v| own(*v)));
        if !own_values {
            if let Some(r) = self.declared(key, prop, &own, true, depth, visiting) {
                return Some(r);
            }
        }
        let valued = self.res_name(key, depth, visiting, at);
        if valued
            .as_ref()
            .is_some_and(|r| self.client_of(r.path.clone()).is_some())
        {
            return valued;
        }
        if own_values {
            return self
                .declared(key, prop, &own, true, depth, visiting)
                .or(valued);
        }
        valued.or_else(|| self.declared(key, prop, &related, true, depth, visiting))
    }

    /// The classes whose fields `class` may take: itself and the classes it names as bases in the
    /// file, at any depth. Their last names.
    fn lineage(&self, class: &str) -> HashSet<String> {
        let mut seen = HashSet::new();
        let mut stack = vec![class.to_string()];
        while let Some(c) = stack.pop() {
            if let Some(bases) = self.class_bases.get(&c) {
                stack.extend(bases.iter().filter(|b| !seen.contains(*b)).cloned());
            }
            seen.insert(c);
        }
        seen
    }

    /// Whether a node is in a class whose fields `class`'s code may read: one of its lineage, or
    /// no class at all (code outside a class reads any).
    fn related_to(&self, class: Option<&str>) -> impl Fn(Node<'t>) -> bool + '_ {
        let lineage = class.map(|c| self.lineage(c));
        move |n: Node<'t>| match &lineage {
            None => true,
            Some(l) => class_name_of(n, self.src).is_none_or(|c| l.contains(&c)),
        }
    }

    /// Records the classes a class names as its bases: a Python class's superclasses, a
    /// JavaScript or TypeScript class's `extends`; each by its last name (`base.Twilio` is
    /// `Twilio`).
    fn record_bases(&mut self, class: Node<'t>) {
        let Some(name) = field(class, "name") else {
            return;
        };
        let last = |s: &str| s.rsplit('.').next().unwrap_or(s).trim().to_string();
        let mut bases = Vec::new();
        if py(self.lang) {
            if let Some(args) = field(class, "superclasses") {
                for a in kids(args) {
                    if matches!(a.kind(), "identifier" | "attribute") {
                        bases.push(last(self.t(a)));
                    }
                }
            }
        } else if let Some(heritage) = kids(class)
            .into_iter()
            .find(|k| k.kind() == "class_heritage")
        {
            let parts = match kids(heritage)
                .into_iter()
                .find(|k| k.kind() == "extends_clause")
            {
                Some(extends) => kids(extends),
                None => kids(heritage),
            };
            for p in parts {
                if matches!(p.kind(), "identifier" | "member_expression") {
                    bases.push(last(self.t(p)));
                }
            }
        }
        self.class_bases
            .entry(self.t(name).to_string())
            .or_default()
            .extend(bases);
    }

    /// The method `name` of the class `c` as a type names it: a class the file defines or
    /// imports (`Assistant`), or one of a module it imports (`assistant.Assistant`).
    fn target_of_class(&self, c: &str, name: String) -> Option<TargetRef> {
        if let Some((root, class)) = c.split_once('.') {
            if class.contains('.') {
                return None;
            }
            let module = match self.import_src.get(root)? {
                (m, None) => m.clone(),
                // `from pkg import mod`: Python only.
                (m, Some(member)) if py(self.lang) => format!("{m}.{member}"),
                _ => return None,
            };
            return Some(TargetRef::Module {
                module,
                class: Some(class.to_string()),
                name,
            });
        }
        if self.local_classes.contains(c) {
            return Some(TargetRef::Local {
                class: Some(c.to_string()),
                name,
            });
        }
        match self.import_src.get(c)? {
            (m, Some(member)) => Some(TargetRef::Module {
                module: m.clone(),
                class: Some(member.clone()),
                name,
            }),
            (_, None) => None,
        }
    }

    fn target_of_object(
        &self,
        obj: Node<'t>,
        name: String,
        class_here: Option<String>,
        at: Node<'t>,
    ) -> Option<TargetRef> {
        let obj = unwrap(obj);
        let o = self.t(obj);
        if obj.kind() == "this" || o == "self" || o == "cls" {
            return class_here.map(|c| TargetRef::Local {
                class: Some(c),
                name,
            });
        }
        if obj.kind() == "identifier" {
            if self.local_classes.contains(o) {
                return Some(TargetRef::Local {
                    class: Some(o.to_string()),
                    name,
                });
            }
            match self.import_src.get(o) {
                Some((m, None)) => {
                    return Some(TargetRef::Module {
                        module: m.clone(),
                        class: None,
                        name,
                    })
                }
                Some((m, Some(c))) if c.starts_with(char::is_uppercase) => {
                    return Some(TargetRef::Module {
                        module: m.clone(),
                        class: Some(c.clone()),
                        name,
                    })
                }
                _ => {}
            }
            // `svc = Service()`, then `svc.run()`; `provider = get_provider()`, then
            // `provider.reply()`.
            let v = self.value_before(o, at)?;
            return self.target_of_value(v, name, class_here);
        }
        // `self.llm = Factory.create(config)` (or `= Service()`), then `self.llm.reply()`.
        if matches!(obj.kind(), "attribute" | "member_expression") {
            let inner = field(obj, "object").map(unwrap);
            let prop = field(obj, "attribute").or_else(|| field(obj, "property"));
            if let (Some(inner), Some(prop)) = (inner, prop) {
                if inner.kind() == "this" || matches!(self.t(inner), "self" | "this") {
                    let key = format!("self.{}", self.t(prop));
                    let v = self.assigns.get(&key)?.iter().copied().find(|v| {
                        matches!(
                            unwrap(*v).kind(),
                            "call" | "call_expression" | "new_expression"
                        )
                    })?;
                    return self.target_of_value(v, name, class_here);
                }
            }
        }
        // `pkg.mod.fn()` after `import pkg.mod`.
        if py(self.lang)
            && obj.kind() == "attribute"
            && o.chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
        {
            let root = o.split('.').next()?;
            if let Some((m, None)) = self.import_src.get(root) {
                let rest = &o[root.len()..];
                return Some(TargetRef::Module {
                    module: format!("{m}{rest}"),
                    class: None,
                    name,
                });
            }
        }
        None
    }

    /// The method `name` of what the value `v` makes: of the class it constructs (`Service()`,
    /// `new Service()`), else of what the function it calls returns (`get_provider(name)`,
    /// `Factory.create(config)`), when that function is the file's or one it imports.
    fn target_of_value(
        &self,
        v: Node<'t>,
        name: String,
        class_here: Option<String>,
    ) -> Option<TargetRef> {
        let v = unwrap(v);
        if !matches!(v.kind(), "call" | "call_expression" | "new_expression") {
            return None;
        }
        let ctor = unwrap(field(v, "function").or_else(|| field(v, "constructor"))?);
        if ctor.kind() == "identifier" {
            let c = self.t(ctor);
            if self.local_classes.contains(c) {
                return Some(TargetRef::Local {
                    class: Some(c.to_string()),
                    name,
                });
            }
            if let Some((m, Some(member))) = self.import_src.get(c) {
                if v.kind() == "new_expression" || member.starts_with(char::is_uppercase) {
                    return Some(TargetRef::Module {
                        module: m.clone(),
                        class: Some(member.clone()),
                        name,
                    });
                }
            }
        }
        if v.kind() == "new_expression" {
            return None;
        }
        let factory = self.function_ref(ctor, class_here)?;
        Some(TargetRef::Returned {
            factory: Box::new(factory),
            name,
        })
    }

    /// The function a callee names, when it is one of the file's or of a module it imports:
    /// `get_provider`, `Factory.create`, `self.make`, `factories.create`.
    fn function_ref(&self, f: Node<'t>, class_here: Option<String>) -> Option<TargetRef> {
        match f.kind() {
            "identifier" => {
                let n = self.t(f);
                if self.local_functions.contains(n) {
                    return Some(TargetRef::Local {
                        class: None,
                        name: n.to_string(),
                    });
                }
                match self.import_src.get(n)? {
                    (m, Some(member)) => Some(TargetRef::Module {
                        module: m.clone(),
                        class: None,
                        name: member.clone(),
                    }),
                    (_, None) => None,
                }
            }
            "attribute" | "member_expression" => {
                let obj = unwrap(field(f, "object")?);
                let prop = field(f, "attribute").or_else(|| field(f, "property"))?;
                let name = self.t(prop).to_string();
                let o = self.t(obj);
                if obj.kind() == "this" || o == "self" || o == "cls" {
                    return class_here.map(|c| TargetRef::Local {
                        class: Some(c),
                        name,
                    });
                }
                if obj.kind() != "identifier" {
                    return None;
                }
                if self.local_classes.contains(o) {
                    return Some(TargetRef::Local {
                        class: Some(o.to_string()),
                        name,
                    });
                }
                let (m, member) = self.import_src.get(o)?;
                Some(TargetRef::Module {
                    module: m.clone(),
                    class: member.clone(),
                    name,
                })
            }
            _ => None,
        }
    }

    fn t(&self, n: Node<'_>) -> &'t str {
        text(n, self.src)
    }

    /// The AI clients (or functions) made at the top level, by the name another module imports
    /// them by: each top-level `x = ...` or `const x = ...` (exported or not: an import of a
    /// name the module does not export fails anyway), `export default ...` and CommonJS's
    /// `module.exports = ...`, `module.exports = { x }` and `exports.x = ...`. Each with what its
    /// constructor says of a timeout.
    fn exports(&self, root: Node<'t>) -> Vec<(String, String, ClientTimeout)> {
        let mut out = Vec::new();
        let mut imports_at_top = false;
        for top in kids(root) {
            let mut n = top;
            if n.kind() == "export_statement" {
                if let Some(d) = field(n, "declaration") {
                    n = d;
                } else if let Some(v) = field(n, "value") {
                    if let Some((p, t)) = self.client_export(v) {
                        out.push(("default".to_string(), p, t));
                    }
                    continue;
                }
            }
            match n.kind() {
                "lexical_declaration" | "variable_declaration" => {
                    for d in kids(n)
                        .into_iter()
                        .filter(|k| k.kind() == "variable_declarator")
                    {
                        if let (Some(name), Some(v)) = (field(d, "name"), field(d, "value")) {
                            if name.kind() == "identifier" {
                                if let Some((p, t)) = self.client_export(v) {
                                    out.push((self.t(name).to_string(), p, t));
                                }
                            }
                        }
                    }
                }
                "expression_statement" => {
                    for a in kids(n) {
                        if let (Some(l), Some(r)) = (field(a, "left"), field(a, "right")) {
                            self.export_of(l, r, &mut out);
                        }
                    }
                }
                "import_statement" | "import_from_statement" if py(self.lang) => {
                    imports_at_top = true;
                }
                _ => {}
            }
        }
        // A Python module re-exports what it imports: `import litellm`, `from litellm import
        // completion` are importable from it by those names. Its imports are looked through
        // once, however many import statements it has.
        if imports_at_top {
            for (local, (module, member)) in &self.import_src {
                let path = match member {
                    Some(m) => format!("{module}.{m}"),
                    None => module.clone(),
                };
                if self.imports.get(local) == Some(&path) {
                    if let Some(p) = self.client_of(path) {
                        out.push((local.clone(), p, ClientTimeout::unseen()));
                    }
                }
            }
        }
        out.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }

    /// The names this JavaScript or TypeScript file re-exports from another module, as
    /// `FileOut::re_exports` holds them; `export * as ns from` is none.
    fn re_exports(&self, root: Node<'t>) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        if py(self.lang) {
            return out;
        }
        for n in kids(root) {
            if n.kind() != "export_statement" {
                continue;
            }
            let Some(module) = field(n, "source").and_then(|s| plain_string(s, self.src)) else {
                continue;
            };
            let parts = kids(n);
            match parts.iter().find(|k| k.kind() == "export_clause") {
                Some(clause) => {
                    for spec in kids(*clause)
                        .into_iter()
                        .filter(|k| k.kind() == "export_specifier")
                    {
                        let Some(name) = field(spec, "name") else {
                            continue;
                        };
                        let name = self.t(name).trim_matches(['"', '\'']).to_string();
                        let alias = field(spec, "alias").map_or_else(
                            || name.clone(),
                            |a| self.t(a).trim_matches(['"', '\'']).to_string(),
                        );
                        out.push((alias, module.clone(), name));
                    }
                }
                None if !parts.iter().any(|k| k.kind() == "namespace_export") => {
                    out.push(("*".to_string(), module, "*".to_string()));
                }
                None => {}
            }
        }
        out
    }

    /// The client (or function) an exported value resolves to, with what its constructor says of
    /// a timeout.
    fn client_export(&self, v: Node<'t>) -> Option<(String, ClientTimeout)> {
        let res = self.resolve(v)?;
        let timeout = self.ctor_timeout(&res);
        Some((self.client_of(res.path)?, timeout))
    }

    /// What the constructor a resolution reached (and the calls chained after it) says of a
    /// timeout; a function or a client made where the scan cannot see may carry one.
    fn ctor_timeout(&self, res: &Res<'t>) -> ClientTimeout {
        let Some(c) = res.ctor else {
            return ClientTimeout::unseen();
        };
        let ctor = self.args(c);
        let chained: Vec<Args<'t>> = res.chain.iter().map(|n| self.args(*n)).collect();
        // As for a call on a client made here: a timeout by name, or where else the SDK takes
        // one (`reads.rs`); `timeout=None` is none.
        let node = chained
            .iter()
            .find_map(|a| a.any(&["timeout", "request_timeout", "timeoutMs"]))
            .or_else(|| ctor.any(&["timeout", "request_timeout", "timeoutMs"]))
            .or_else(|| self.client_timeout(&ctor))
            .filter(|v| !matches!(self.t(unwrap(*v)), "None" | "null" | "undefined"));
        // A `config` the scan cannot read (imported, made by a function) may set one.
        ClientTimeout {
            set: node.is_some(),
            value: node.and_then(|v| number(v, self.src)),
            may_be_set: node.is_none()
                && (ctor.spread || chained.iter().any(|a| a.spread) || self.config_unread(&ctor)),
        }
    }

    /// One top-level assignment's export: `x = client` in Python; `module.exports = client`,
    /// `module.exports = { x, y: z }`, `exports.x = client` in JavaScript.
    fn export_of(&self, l: Node<'t>, r: Node<'t>, out: &mut Vec<(String, String, ClientTimeout)>) {
        let left = self.t(l);
        if l.kind() == "identifier" {
            if py(self.lang) {
                if let Some((p, t)) = self.client_export(r) {
                    out.push((left.to_string(), p, t));
                }
            }
            return;
        }
        if left == "module.exports" {
            let r = unwrap(r);
            if r.kind() != "object" {
                if let Some((p, t)) = self.client_export(r) {
                    out.push(("default".to_string(), p, t));
                }
                return;
            }
            for p in kids(r) {
                let (name, value) = match p.kind() {
                    "shorthand_property_identifier" => (self.t(p).to_string(), None),
                    "pair" => match (field(p, "key"), field(p, "value")) {
                        (Some(k), Some(v)) => (self.t(k).to_string(), Some(v)),
                        _ => continue,
                    },
                    _ => continue,
                };
                let found = match value {
                    Some(v) => self.client_export(v),
                    None => {
                        self.steps.set(RES_STEPS);
                        self.res_name(&name, 0, &mut Vec::new(), p).and_then(|res| {
                            let t = self.ctor_timeout(&res);
                            Some((self.client_of(res.path)?, t))
                        })
                    }
                };
                if let Some((path, t)) = found {
                    out.push((name, path, t));
                }
            }
            return;
        }
        let name = left
            .strip_prefix("module.exports.")
            .or_else(|| left.strip_prefix("exports."));
        if let (Some(name), false) = (name, py(self.lang)) {
            if let Some((p, t)) = self.client_export(r) {
                out.push((name.to_string(), p, t));
            }
        }
    }

    /// `path`, when it starts from an AI library (the library's module in Python, its package
    /// in JavaScript), or is one of boto3's Bedrock or SageMaker runtime clients.
    fn client_of(&self, path: String) -> Option<String> {
        let boto3 = [
            "bedrock-runtime()",
            "bedrock-agent-runtime()",
            "bedrock-agentcore()",
            "sagemaker-runtime()",
        ];
        if boto3.iter().any(|c| path.starts_with(c)) {
            return Some(path);
        }
        let before_call = path.split('(').next().unwrap_or("");
        let module = if py(self.lang) {
            before_call
        } else {
            package_of(before_call)
        };
        catalog::lead_library(self.lang, module)
            .is_some()
            .then_some(path)
    }

    /// Reads the file: the first pass gathers imports, assignments and schemas; the second
    /// walks scopes and finds the calls.
    pub fn run(mut self) -> FileOut {
        let root = self.tree.root_node();
        self.gather(root);
        // A name imported from a module that makes a client of it is read as that client; a
        // factory's name, as a function that returns it (`returned`).
        for (local, shared) in &self.clients {
            if !shared.factory {
                self.imports.insert(local.clone(), shared.path.clone());
            }
        }
        let mut imported: Vec<(String, String, Option<String>)> = self
            .import_src
            .iter()
            .map(|(local, (m, member))| (local.clone(), m.clone(), member.clone()))
            .collect();
        imported.sort();
        self.out.imported_names = imported;
        for (name, path, timeout) in self.exports(root) {
            self.out.export_timeouts.push((name.clone(), timeout));
            self.out.exports.push((name, path));
        }
        self.out.factories = self.factories();
        self.out.re_exports = self.re_exports(root);
        self.out.main_guard = py(self.lang) && has_main_guard(self.src);
        // LangSmith's tracing switched on in the code (`LANGSMITH_TRACING`, or LangChain's older
        // `LANGCHAIN_TRACING_V2`): the app may already send its traces there.
        if ["LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2"]
            .iter()
            .any(|s| self.src.contains(s))
            && !self.out.tracing.contains(&"langsmith")
        {
            self.out.tracing.push("langsmith");
        }
        let mut scopes = vec![Scope {
            is_class: false,
            name: String::new(),
            node: None,
            params: Vec::new(),
            loops: Vec::new(),
            tries: Vec::new(),
            decorators: String::new(),
        }];
        self.visit(root, &mut scopes, 0);
        self.keep_held_leads();
        self.finish();
        self.out.over_steps = self.out_of_steps();
        self.out
    }

    // ----- the first pass -----

    fn gather(&mut self, root: Node<'t>) {
        self.locals(root);
        let mut stack = vec![(root, 0u32)];
        while let Some((n, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                continue;
            }
            if !self.step() {
                break;
            }
            if CLASS_KINDS.contains(&n.kind()) {
                self.record_bases(n);
            }
            if FUNCTION_KINDS.contains(&n.kind()) {
                self.fns.push(FnSpan {
                    start: n.start_byte(),
                    end: n.end_byte(),
                    id: n.id(),
                    parent: None,
                });
            }
            match n.kind() {
                "import_statement" if py(self.lang) => self.py_import(n),
                "import_from_statement" if py(self.lang) => self.py_from_import(n),
                "import_statement" => self.js_import(n),
                "assignment" if py(self.lang) => {
                    if let (Some(l), Some(r)) = (field(n, "left"), field(n, "right")) {
                        self.assign(l, r);
                    }
                    self.class_field(n);
                }
                "variable_declarator" => {
                    if let (Some(l), Some(r)) = (field(n, "name"), field(n, "value")) {
                        if l.kind() == "identifier"
                            && matches!(
                                r.kind(),
                                "arrow_function" | "function_expression" | "function"
                            )
                        {
                            self.fn_defs
                                .entry(self.t(l).to_string())
                                .or_default()
                                .push(r);
                        }
                        self.js_declarator(l, r);
                    }
                }
                "function_definition"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_definition" => {
                    if let Some(name) = field(n, "name") {
                        self.fn_defs
                            .entry(self.t(name).to_string())
                            .or_default()
                            .push(n);
                    }
                }
                "assignment_expression" => {
                    if let (Some(l), Some(r)) = (field(n, "left"), field(n, "right")) {
                        self.assign(l, r);
                    }
                }
                "public_field_definition" | "field_definition" => {
                    let name = field(n, "name").or_else(|| field(n, "property"));
                    if let Some(l) = name {
                        // `self.x`, and `<Class>.x` for a static field read through the class.
                        let mut keys = vec![format!("self.{}", self.t(l))];
                        keys.extend(
                            class_name_of(n, self.src).map(|c| format!("{c}.{}", self.t(l))),
                        );
                        for key in keys {
                            if let Some(r) = field(n, "value") {
                                self.assigns.entry(key.clone()).or_default().push(r);
                            }
                            if let Some(ty) = field(n, "type") {
                                self.typed_fields.entry(key).or_default().push(ty);
                            }
                        }
                    }
                }
                // `constructor(private readonly openai: OpenAI)`: a parameter property is a field
                // of its class, typed, and given its default when it has one.
                "required_parameter" | "optional_parameter" if parameter_property(n) => {
                    if let Some(p) = field(n, "pattern").filter(|p| p.kind() == "identifier") {
                        let key = format!("self.{}", self.t(p));
                        if let Some(v) = field(n, "value") {
                            self.assigns.entry(key.clone()).or_default().push(v);
                        }
                        if let Some(ty) = field(n, "type") {
                            self.typed_fields.entry(key).or_default().push(ty);
                        }
                    }
                }
                "class_definition" if py(self.lang) => self.py_schema(n),
                "as_pattern" if py(self.lang) => {
                    if let Some((l, r)) = crate::calls::with_binding(n) {
                        self.assign(l, r);
                    }
                }
                _ => {}
            }
            for k in kids(n).into_iter().rev() {
                stack.push((k, depth + 1));
            }
        }
        // The values of each name in the order they are written, and each function's own
        // function: what finding the value nearest a use needs.
        for values in self.assigns.values_mut() {
            values.sort_by_key(|v| v.start_byte());
        }
        self.fns
            .sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
        let mut open: Vec<usize> = Vec::new();
        for i in 0..self.fns.len() {
            while open
                .last()
                .is_some_and(|o| self.fns[*o].end <= self.fns[i].start)
            {
                open.pop();
            }
            self.fns[i].parent = open.last().copied();
            open.push(i);
        }
        let mut top: HashMap<String, Vec<Node<'t>>> = HashMap::new();
        for (name, values) in &self.assigns {
            let at_top: Vec<Node<'t>> = values
                .iter()
                .copied()
                .filter(|v| self.fn_of(*v).is_none())
                .collect();
            if !at_top.is_empty() {
                top.insert(name.clone(), at_top);
            }
        }
        self.top_values = top;
    }

    /// The function `n` is in, as its place in `fns`; `None` at the top level (a class body
    /// counts as the top level). A function is not in itself.
    fn fn_of(&self, n: Node<'_>) -> Option<usize> {
        let (start, end) = (n.start_byte(), n.end_byte());
        let after = self.fns.partition_point(|f| f.start <= start);
        let mut at = after.checked_sub(1);
        while let Some(i) = at {
            let f = &self.fns[i];
            if f.start <= start && end <= f.end && f.id != n.id() {
                return Some(i);
            }
            at = f.parent;
        }
        None
    }

    /// Whether the file names a Bedrock, AgentCore or SageMaker runtime client
    /// (`"bedrock-runtime"`, `"bedrock-agent-runtime"`, `"bedrock-agentcore"`,
    /// `"sagemaker-runtime"`), or calls a factory of another module that returns one: where an
    /// import of boto3 is a lead.
    fn names_runtime_client(&self) -> bool {
        const RUNTIMES: [&str; 4] = [
            "bedrock-runtime",
            "bedrock-agent-runtime",
            "bedrock-agentcore",
            "sagemaker-runtime",
        ];
        RUNTIMES.iter().any(|s| self.src.contains(s))
            || self.clients.values().any(|s| {
                s.factory
                    && RUNTIMES
                        .iter()
                        .any(|r| s.path.starts_with(&format!("{r}()")))
            })
    }

    /// A lead when `module` is an AI library's, at `at`'s line: boto3 only in a file that names
    /// a Bedrock, AgentCore or SageMaker runtime client or calls a factory returning one. An
    /// import of types only is held back (`held_leads`): it is a lead only when it is the file's
    /// only import of its library (`run`). A framework's model base type is a `model_type` lead,
    /// types only or not.
    fn lead(&mut self, module: &str, at: Node<'t>) {
        if let Some(tool) = catalog::tracing_tool(self.lang, module) {
            if !self.out.tracing.contains(&tool) {
                self.out.tracing.push(tool);
            }
        }
        let (library, priced, kind) = match catalog::model_type_library(self.lang, module) {
            Some((library, priced)) => (library, priced, LeadKind::ModelType),
            None => match catalog::lead_library(self.lang, module) {
                Some((library, priced)) => (library, priced, LeadKind::Import),
                None => return,
            },
        };
        // boto3 is a lead where a model may be called: a Bedrock, AgentCore or SageMaker runtime
        // client, in the file or from a factory it calls.
        if library == "boto3" && !self.names_runtime_client() {
            return;
        }
        let lead = LeadOut {
            line: line(at),
            library,
            priced,
            kind,
            // A model base type's module (`langchain_core`) names no provider.
            provider: catalog::langchain_package_provider(module),
        };
        if kind == LeadKind::Import && crate::leads::type_only(self.lang, module, at, self.src) {
            if !self.held_leads.iter().any(|l| l.library == library) {
                self.held_leads.push(lead);
            }
            return;
        }
        self.out.leads.push(lead);
    }

    /// The safety net: a library the file imports for types only, and in no other import, keeps
    /// a lead at the first of those imports. A client typed with its class (a field, a
    /// parameter) may be called there, in a shape the scan does not follow.
    fn keep_held_leads(&mut self) {
        for held in std::mem::take(&mut self.held_leads) {
            let imported = self.out.leads.iter().any(|l| {
                l.library == held.library
                    && matches!(l.kind, LeadKind::Import | LeadKind::ModelType)
            });
            if !imported {
                self.out.leads.push(held);
            }
        }
    }

    /// A read of a provider's key variable: a `key_variable` lead, unless the file has a lead of
    /// that library already (its import, or an earlier read).
    fn key_lead(&mut self, n: Node<'t>) {
        let Some((library, priced)) = crate::leads::key_read(self.lang, n, self.src) else {
            return;
        };
        // An import of types only held back counts: it is kept as the file's lead (`run`).
        let imported = self.out.leads.iter().any(|l| l.library == library)
            || self.held_leads.iter().any(|l| l.library == library);
        if !imported {
            self.out.leads.push(LeadOut {
                line: line(n),
                library,
                priced,
                kind: LeadKind::KeyVariable,
                // A key variable is a library's own client's, never a LangChain package's.
                provider: None,
            });
        }
    }

    fn py_import(&mut self, n: Node<'t>) {
        for name in fields(n, "name") {
            match name.kind() {
                "dotted_name" => {
                    let full = self.t(name);
                    self.lead(full, n);
                    let first = full.split('.').next().unwrap_or(full).to_string();
                    self.import_src.insert(first.clone(), (first.clone(), None));
                    self.imports.insert(first.clone(), first);
                }
                "aliased_import" => {
                    if let (Some(m), Some(a)) = (field(name, "name"), field(name, "alias")) {
                        self.lead(self.t(m), n);
                        self.import_src
                            .insert(self.t(a).to_string(), (self.t(m).to_string(), None));
                        self.imports
                            .insert(self.t(a).to_string(), self.t(m).to_string());
                    }
                }
                _ => {}
            }
        }
    }

    fn py_from_import(&mut self, n: Node<'t>) {
        let Some(module) = field(n, "module_name") else {
            return;
        };
        let module = self.t(module).to_string();
        // `from openai import OpenAI` is a lead of its module; `from google import genai` of
        // the module it names.
        let whole = catalog::lead_library(self.lang, &module).is_some();
        if whole {
            self.lead(&module, n);
        }
        for name in fields(n, "name") {
            let (member, local) = match name.kind() {
                "dotted_name" => (self.t(name), self.t(name)),
                "aliased_import" => match (field(name, "name"), field(name, "alias")) {
                    (Some(m), Some(a)) => (self.t(m), self.t(a)),
                    _ => continue,
                },
                _ => continue,
            };
            if !whole {
                self.lead(&format!("{module}.{member}"), n);
            }
            self.import_src.insert(
                local.to_string(),
                (module.clone(), Some(member.to_string())),
            );
            self.imports
                .insert(local.to_string(), format!("{module}.{member}"));
        }
    }

    fn js_import(&mut self, n: Node<'t>) {
        let Some(source) = field(n, "source").and_then(|s| plain_string(s, self.src)) else {
            return;
        };
        self.lead(&source, n);
        for clause in kids(n).into_iter().filter(|k| k.kind() == "import_clause") {
            for part in kids(clause) {
                match part.kind() {
                    "identifier" => {
                        self.import_src.insert(
                            self.t(part).to_string(),
                            (source.clone(), Some("default".to_string())),
                        );
                        self.imports
                            .insert(self.t(part).to_string(), format!("{source}.default"));
                    }
                    "namespace_import" => {
                        if let Some(id) = kids(part).into_iter().find(|k| k.kind() == "identifier")
                        {
                            self.import_src
                                .insert(self.t(id).to_string(), (source.clone(), None));
                            self.imports.insert(self.t(id).to_string(), source.clone());
                        }
                    }
                    "named_imports" => {
                        for spec in kids(part)
                            .into_iter()
                            .filter(|k| k.kind() == "import_specifier")
                        {
                            let Some(name) = field(spec, "name") else {
                                continue;
                            };
                            let local = field(spec, "alias").unwrap_or(name);
                            let member = self.t(name).trim_matches(['"', '\'']);
                            self.import_src.insert(
                                self.t(local).to_string(),
                                (source.clone(), Some(member.to_string())),
                            );
                            self.imports
                                .insert(self.t(local).to_string(), format!("{source}.{member}"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// `const x = require("m")`, `const { a, b: c } = require("m")`, or any other declaration.
    fn js_declarator(&mut self, l: Node<'t>, r: Node<'t>) {
        let required = self.required_module(r);
        if let Some(m) = &required {
            self.lead(m, r);
        }
        // `const sdk = await import("openai")`, `const { default: OpenAI } = await import(...)`:
        // the module, read as `require`'s (its lead is the import call's own).
        let required = required.or_else(|| {
            let c = unwrap(r);
            (c.kind() == "call_expression")
                .then(|| self.dynamic_module(c))
                .flatten()
        });
        match (l.kind(), required) {
            ("identifier", Some(m)) => {
                self.import_src
                    .insert(self.t(l).to_string(), (m.clone(), None));
                self.imports.insert(self.t(l).to_string(), m);
            }
            ("object_pattern", Some(m)) => {
                for p in kids(l) {
                    match p.kind() {
                        "shorthand_property_identifier_pattern" => {
                            let name = self.t(p).to_string();
                            self.import_src
                                .insert(name.clone(), (m.clone(), Some(name.clone())));
                            self.imports.insert(name.clone(), format!("{m}.{name}"));
                        }
                        "pair_pattern" => {
                            if let (Some(k), Some(v)) = (field(p, "key"), field(p, "value")) {
                                self.import_src.insert(
                                    self.t(v).to_string(),
                                    (m.clone(), Some(self.t(k).to_string())),
                                );
                                self.imports
                                    .insert(self.t(v).to_string(), format!("{m}.{}", self.t(k)));
                            }
                        }
                        _ => {}
                    }
                }
            }
            ("identifier", None) => {
                self.assigns
                    .entry(self.t(l).to_string())
                    .or_default()
                    .push(r);
            }
            _ => {}
        }
    }

    fn required_module(&self, r: Node<'t>) -> Option<String> {
        let r = unwrap(r);
        if r.kind() != "call_expression" {
            return None;
        }
        let f = field(r, "function")?;
        if self.t(f) != "require" {
            return None;
        }
        let args = field(r, "arguments")?;
        kids(args).first().and_then(|a| plain_string(*a, self.src))
    }

    fn assign(&mut self, l: Node<'t>, r: Node<'t>) {
        let key = match l.kind() {
            "identifier" => self.t(l).to_string(),
            "attribute" | "member_expression" => {
                let obj = field(l, "object");
                let prop = field(l, "attribute").or_else(|| field(l, "property"));
                match (obj, prop) {
                    (Some(o), Some(p)) if matches!(self.t(o), "self" | "this" | "cls") => {
                        format!("self.{}", self.t(p))
                    }
                    _ => return,
                }
            }
            _ => return,
        };
        self.assigns.entry(key).or_default().push(r);
    }

    /// A Python assignment in a class's own body (`_shared = OpenAI()`, `client: AsyncOpenAI`, a
    /// pydantic model's or a dataclass's field): the class's field, read as `self.<name>`,
    /// `cls.<name>` and `<Class>.<name>`, with its value and the type it is declared with.
    fn class_field(&mut self, n: Node<'t>) {
        let Some(class) = class_body_of(n) else {
            return;
        };
        let (Some(l), Some(c)) = (field(n, "left"), field(class, "name")) else {
            return;
        };
        if l.kind() != "identifier" {
            return;
        }
        let name = self.t(l);
        for key in [format!("self.{name}"), format!("{}.{name}", self.t(c))] {
            if let Some(r) = field(n, "right") {
                self.assigns.entry(key.clone()).or_default().push(r);
            }
            if let Some(ty) = field(n, "type") {
                self.typed_fields.entry(key).or_default().push(ty);
            }
        }
    }

    /// A Pydantic model, `TypedDict` or `Enum` class: its fields or members.
    fn py_schema(&mut self, n: Node<'t>) {
        let (Some(name), Some(body)) = (field(n, "name"), field(n, "body")) else {
            return;
        };
        let supers = field(n, "superclasses").map(|s| self.t(s)).unwrap_or("");
        let is_enum = supers.contains("Enum");
        let is_model = supers.contains("BaseModel")
            || supers.contains("TypedDict")
            || supers.contains("RootModel");
        if !is_enum && !is_model {
            return;
        }
        let mut annotated: Vec<&str> = Vec::new();
        let mut members = 0u32;
        for stmt in kids(body) {
            if stmt.kind() != "expression_statement" {
                continue;
            }
            for a in kids(stmt).into_iter().filter(|k| k.kind() == "assignment") {
                let Some(left) = field(a, "left") else {
                    continue;
                };
                let lname = self.t(left);
                if left.kind() != "identifier" || lname.starts_with('_') || lname == "model_config"
                {
                    continue;
                }
                match field(a, "type") {
                    Some(ty) if !self.t(ty).starts_with("ClassVar") => annotated.push(self.t(ty)),
                    Some(_) => {}
                    None => members += 1,
                }
            }
        }
        let kind = if is_enum {
            SchemaKind::Enum {
                members: members + annotated.len() as u32,
            }
        } else {
            let label = match annotated.as_slice() {
                [one] => label_of_annotation(one),
                _ => None,
            };
            SchemaKind::Model {
                fields: annotated.len() as u32,
                label,
            }
        };
        let whole = n
            .parent()
            .filter(|p| p.kind() == "decorated_definition")
            .unwrap_or(n);
        self.out.schemas.push(SchemaDef {
            name: self.t(name).to_string(),
            kind,
            lines: (line(whole), end_line(whole)),
        });
    }

    // ----- resolving expressions -----

    fn res(&self, n: Node<'t>, depth: u32, visiting: &mut Vec<String>) -> Option<Res<'t>> {
        if depth > 10 {
            return None;
        }
        // Each resolution has a budget of steps: a minified file's one-letter names, each given
        // thousands of values from one another, would otherwise branch without end.
        if !self.look() {
            return None;
        }
        let n = unwrap(n);
        match n.kind() {
            "identifier" => {
                let name = self.t(n).to_string();
                if let Some(p) = self.imports.get(&name) {
                    return Some(Res {
                        path: p.clone(),
                        ctor: None,
                        chain: Vec::new(),
                    });
                }
                // A parameter whose type names an SDK's client class is that client.
                if let Some(r) = self.typed_client(n) {
                    return Some(r);
                }
                self.res_name(&name, depth, visiting, n)
            }
            "attribute" | "member_expression" => {
                let obj = field(n, "object")?;
                let prop = field(n, "attribute").or_else(|| field(n, "property"))?;
                let prop = self.t(prop);
                if obj.kind() == "this" || matches!(self.t(obj), "self" | "cls") {
                    return self.self_member(&format!("self.{prop}"), prop, depth, visiting, n);
                }
                // A class attribute read through the class's name (`Pool._shared`).
                if obj.kind() == "identifier" && self.local_classes.contains(self.t(obj)) {
                    let key = format!("{}.{prop}", self.t(obj));
                    let found = self.res_name(&key, depth, visiting, n).or_else(|| {
                        self.declared(&key, prop, &|_: Node<'t>| true, false, depth, visiting)
                    });
                    if found.is_some() {
                        return found;
                    }
                }
                let base = self.res(obj, depth + 1, visiting)?;
                Some(Res {
                    path: format!("{}.{prop}", base.path),
                    ..base
                })
            }
            "call" | "call_expression" | "new_expression" => {
                // `(await import("openai")).default`, `importlib.import_module("openai")`: the
                // library, loaded when needed.
                if n.kind() != "new_expression" {
                    if let Some(m) = self.dynamic_module(n) {
                        return Some(Res {
                            path: m,
                            ctor: None,
                            chain: Vec::new(),
                        });
                    }
                }
                let f = field(n, "function").or_else(|| field(n, "constructor"))?;
                // `f.bind(obj)` in JavaScript is `f`, bound.
                if !py(self.lang) && f.kind() == "member_expression" {
                    let prop = field(f, "property").map(|p| self.t(p));
                    if prop == Some("bind") {
                        return self.res(field(f, "object")?, depth + 1, visiting);
                    }
                }
                // A function of this file, or a factory of another module, that returns a
                // client: the call is that client.
                if n.kind() != "new_expression" {
                    if let Some(r) = self.returned(f, depth, visiting) {
                        return Some(r);
                    }
                }
                let base = self.res(f, depth + 1, visiting)?;
                if base.path.starts_with("boto3") && base.path.ends_with(".client") {
                    let args = self.args(n);
                    let service = args
                        .positional
                        .first()
                        .copied()
                        .or_else(|| args.get("service_name"))
                        // `SERVICE = "bedrock-runtime"`, then `boto3.client(SERVICE)`.
                        .and_then(|a| self.string_of(a));
                    if let Some(
                        s @ ("bedrock-runtime"
                        | "bedrock-agent-runtime"
                        | "bedrock-agentcore"
                        | "sagemaker-runtime"),
                    ) = service.as_deref()
                    {
                        return Some(Res {
                            path: format!("{s}()"),
                            ctor: Some(n),
                            chain: Vec::new(),
                        });
                    }
                }
                let path = format!("{}()", base.path);
                Some(match base.ctor {
                    None => Res {
                        path,
                        ctor: Some(n),
                        chain: Vec::new(),
                    },
                    Some(c) => {
                        let mut chain = base.chain;
                        chain.push(n);
                        Res {
                            path,
                            ctor: Some(c),
                            chain,
                        }
                    }
                })
            }
            // A LangChain pipe, `prompt | llm | parser`: a call through its model.
            "binary_operator"
                if py(self.lang) && field(n, "operator").is_some_and(|o| self.t(o) == "|") =>
            {
                let mut operands = Vec::new();
                pipe_operands(n, self.src, &mut operands);
                operands.into_iter().find_map(|o| {
                    let r = self.res(o, depth + 1, visiting)?;
                    self.is_client(&r.path).then_some(r)
                })
            }
            // `client or Anthropic()`, `a ?? new OpenAI()`, `X() if c else Y()`: the first side
            // that resolves.
            "boolean_operator"
            | "binary_expression"
            | "conditional_expression"
            | "ternary_expression" => {
                let mut c = n.walk();
                let sides: Vec<Node<'t>> = n.named_children(&mut c).collect();
                sides
                    .into_iter()
                    .rev()
                    .find_map(|s| self.res(s, depth + 1, visiting))
            }
            _ => None,
        }
    }

    /// What a call of `f` returns, when `f` is a factory another module makes (imported by
    /// name), or a function or method of this file (`get_client()`, `self._get_client()`,
    /// `this.client()`) one of whose `return`s is an AI client: that client, as made there.
    /// Only a client: a function that returns a function or a call's answer is not followed.
    fn returned(&self, f: Node<'t>, depth: u32, visiting: &mut Vec<String>) -> Option<Res<'t>> {
        let f = unwrap(f);
        let name = match f.kind() {
            "identifier" => {
                let name = self.t(f);
                if let Some(shared) = self.clients.get(name).filter(|s| s.factory) {
                    return Some(Res {
                        path: shared.path.clone(),
                        ctor: None,
                        chain: Vec::new(),
                    });
                }
                if self.imports.contains_key(name) {
                    return None;
                }
                name
            }
            "attribute" | "member_expression" => {
                let obj = unwrap(field(f, "object")?);
                if !(obj.kind() == "this" || matches!(self.t(obj), "self" | "cls")) {
                    return None;
                }
                self.t(field(f, "attribute").or_else(|| field(f, "property"))?)
            }
            _ => return None,
        };
        let defs = self.fn_defs.get(name)?;
        if defs.len() > 16 {
            return None;
        }
        let key = format!("{name}()");
        if visiting.contains(&key) {
            return None;
        }
        // A method of the class the call is read in comes first: a subclass's override.
        let own = self.self_class.borrow().clone();
        let mut ordered: Vec<Node<'t>> = defs
            .iter()
            .copied()
            .filter(|d| own.is_some() && class_name_of(*d, self.src) == own)
            .collect();
        ordered.extend(defs.iter().copied());
        visiting.push(key);
        let found = ordered.into_iter().find_map(|d| {
            returns_of(d)
                .into_iter()
                .filter_map(|v| self.res(v, depth + 1, visiting))
                .find(|r| self.is_client(&r.path))
        });
        visiting.pop();
        found
    }

    /// Whether `path` is an AI client the catalog knows calls of (`openai.OpenAI()`,
    /// `bedrock-runtime()`, a LangChain model, the `litellm` module), not a function or a
    /// call's answer.
    fn is_client(&self, path: &str) -> bool {
        self.client_of(path.to_string()).is_some() && catalog::client_base(self.lang, path)
    }

    /// The functions this file defines at its top level that return an AI client, by name, with
    /// the client's path: what another module that imports one gets by calling it.
    fn factories(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, defs) in &self.fn_defs {
            let [d] = defs.as_slice() else {
                continue;
            };
            if enclosing_fn(*d).is_some() || in_class(*d) {
                continue;
            }
            let path = returns_of(*d)
                .into_iter()
                .filter_map(|v| self.resolve(v))
                .find(|r| self.is_client(&r.path));
            if let Some(r) = path {
                out.push((name.clone(), r.path));
            }
        }
        out.sort();
        out
    }

    /// Takes one step of the resolution under way and one of the file's; false once either is
    /// spent.
    fn look(&self) -> bool {
        let left = self.steps.get();
        if left == 0 || !self.step() {
            return false;
        }
        self.steps.set(left - 1);
        true
    }

    /// What a name resolves to where it is used: the values given in the same function before
    /// the use first (the nearest first), then the ones given at the top level, then any. A name
    /// given more than `MAX_VALUES_FOLLOWED` values (a bundler's) is followed through the value
    /// nearest before the use in the innermost function around it that gives one (the use's
    /// own, else the one around that, and out), and the top-level one nearest before the use,
    /// never through every value: the cost is bounded by scope and nearness, and the name is
    /// kept. `self.x` is read in the class around the use first.
    fn res_name(
        &self,
        name: &str,
        depth: u32,
        visiting: &mut Vec<String>,
        at: Node<'t>,
    ) -> Option<Res<'t>> {
        if visiting.iter().any(|v| v == name) {
            return None;
        }
        let pinned = self.pinned.borrow().get(name).copied();
        if let Some(v) = pinned {
            visiting.push(name.to_string());
            let found = self.res(v, depth + 1, visiting);
            visiting.pop();
            return found;
        }
        let values = self.assigns.get(name)?;
        let few = values.len() <= MAX_VALUES_FOLLOWED;
        let here = self.fn_of(at);
        let before = values.partition_point(|v| v.start_byte() < at.start_byte());
        let mut ordered: Vec<Node<'t>> = Vec::new();
        let mut scope = here;
        while let Some(f) = scope {
            let start = self.fns[f].start;
            for v in values[..before].iter().rev() {
                if v.start_byte() < start || !self.look() {
                    break;
                }
                if self.fn_of(*v) == Some(f) {
                    ordered.push(*v);
                    if !few {
                        break;
                    }
                }
            }
            // A name given few values is followed through all of them below; one given many,
            // out through the functions around the use until one gives it a value.
            if few || !ordered.is_empty() {
                break;
            }
            scope = self.fns[f].parent;
        }
        let top = self.top_values.get(name).map_or(&[][..], Vec::as_slice);
        if few {
            ordered.extend(top.iter().copied());
            ordered.extend(values.iter().copied());
        } else {
            let near = top.partition_point(|v| v.start_byte() < at.start_byte());
            ordered.extend(
                near.checked_sub(1)
                    .map_or(top.first(), |i| top.get(i))
                    .copied(),
            );
        }
        let mut tried = HashSet::new();
        ordered.retain(|v| tried.insert(v.id()));
        // `self.x` is read in the class around `at`: two classes may each set their own, and
        // when this one sets none, only a class it names as a base in the file (a base class's),
        // never another class beside it.
        if name.starts_with("self.") {
            if let Some(class) = class_name_of(at, self.src) {
                let own =
                    |v: &Node<'t>| class_name_of(*v, self.src).as_deref() == Some(class.as_str());
                if ordered.iter().any(own) {
                    ordered.retain(own);
                } else {
                    let related = self.related_to(Some(&class));
                    ordered.retain(|v| related(*v));
                }
            }
        }
        visiting.push(name.to_string());
        let found = ordered
            .into_iter()
            .find_map(|v| self.res(v, depth + 1, visiting));
        visiting.pop();
        found
    }

    fn resolve(&self, n: Node<'t>) -> Option<Res<'t>> {
        self.steps.set(RES_STEPS);
        self.res(n, 0, &mut Vec::new())
    }

    /// The path an expression's callee resolves to, for a call node.
    fn callee_path(&self, call: Node<'t>) -> Option<String> {
        let f = field(call, "function").or_else(|| field(call, "constructor"))?;
        self.resolve(f).map(|r| r.path)
    }

    /// The value a name was given, when it was given exactly one (in the file).
    fn single_value(&self, name: &str) -> Option<Node<'t>> {
        match self.assigns.get(name)?.as_slice() {
            [one] => Some(*one),
            _ => None,
        }
    }

    /// `n`, or what the identifier `n` was given once.
    fn through_name(&self, n: Node<'t>) -> Node<'t> {
        let n = unwrap(n);
        if n.kind() == "identifier" {
            if let Some(v) = self.single_value(self.t(n)) {
                return unwrap(v);
            }
        }
        n
    }

    fn args(&self, call: Node<'t>) -> Args<'t> {
        let mut out = Args::default();
        let Some(list) = field(call, "arguments") else {
            return out;
        };
        for a in kids(list) {
            match a.kind() {
                "keyword_argument" => {
                    if let (Some(k), Some(v)) = (field(a, "name"), field(a, "value")) {
                        out.named.push((self.t(k).to_string(), v));
                    }
                }
                "dictionary_splat" | "spread_element" => {
                    out.spread = true;
                    out.named_splat = true;
                }
                "list_splat" => out.spread = true,
                "comment" => {}
                _ => out.positional.push(a),
            }
        }
        if !py(self.lang) {
            // An options object: its properties are the named arguments.
            if let Some(first) = out.positional.first().copied() {
                let obj = self.through_name(first);
                if obj.kind() == "object" {
                    let (named, spread) = self.object_pairs(obj);
                    out.named = named;
                    out.spread |= spread;
                    out.body_spread = spread;
                }
            }
        }
        out
    }

    /// A JavaScript call's request options: the argument after its body. The body comes after
    /// the ids the method takes first, counted by the method (`leading_ids`), never read from the
    /// arguments' names; it may be a literal or a name (`create(params, { timeout })`).
    fn request_options(&self, args: &Args<'t>, method: &str) -> Option<Node<'t>> {
        let all = &args.positional;
        let body = leading_ids(method, all.len());
        all.get(body + 1).map(|o| self.through_name(*o))
    }

    /// A dict or object literal's string keys and values.
    fn object_pairs(&self, obj: Node<'t>) -> (Vec<(String, Node<'t>)>, bool) {
        let mut named = Vec::new();
        let mut spread = false;
        for p in kids(obj) {
            match p.kind() {
                "pair" => {
                    if let (Some(k), Some(v)) = (field(p, "key"), field(p, "value")) {
                        let key =
                            plain_string(k, self.src).unwrap_or_else(|| self.t(k).to_string());
                        named.push((key, v));
                    }
                }
                "shorthand_property_identifier" => named.push((self.t(p).to_string(), p)),
                "spread_element" | "dictionary_splat" => spread = true,
                _ => {}
            }
        }
        (named, spread)
    }

    /// The value of `key` in a dict or object literal (or a call like `dict(k=v)` or
    /// `types.GenerateContentConfig(k=v)`), through a name assigned once.
    fn member(&self, n: Node<'t>, key: &str) -> Option<Node<'t>> {
        let n = self.through_name(n);
        match n.kind() {
            "dictionary" | "object" => self
                .object_pairs(n)
                .0
                .into_iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v),
            "call" => self.args(n).get(key),
            _ => None,
        }
    }

    fn member_any(&self, n: Node<'t>, keys: &[&str]) -> Option<Node<'t>> {
        keys.iter().find_map(|k| self.member(n, k))
    }

    /// The items of a list or array literal, through a name assigned once.
    fn items(&self, n: Node<'t>) -> Option<Vec<Node<'t>>> {
        let n = self.through_name(n);
        match n.kind() {
            "list" | "array" | "tuple" => Some(
                kids(n)
                    .into_iter()
                    .filter(|k| k.kind() != "comment")
                    .collect(),
            ),
            _ => None,
        }
    }

    fn string_of(&self, n: Node<'t>) -> Option<String> {
        plain_string(self.through_name(n), self.src)
    }

    // ----- the second pass -----

    fn visit(&mut self, n: Node<'t>, scopes: &mut Vec<Scope<'t>>, depth: u32) {
        if depth > MAX_DEPTH || !self.step() {
            return;
        }
        let kind = n.kind();
        if self.targets.is_none() {
            self.key_lead(n);
        }
        let mut pushed = false;
        let mut loop_pushed = false;
        let mut try_pushed = false;
        match kind {
            "function_definition"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_definition" => {
                let name = field(n, "name")
                    .map_or("<anonymous>", |x| self.t(x))
                    .to_string();
                self.push_scope(n, name, false, scopes);
                pushed = true;
            }
            "class_definition" | "class_declaration" | "class" => {
                if let Some(name) = field(n, "name") {
                    let name = self.t(name).to_string();
                    scopes.push(Scope {
                        is_class: true,
                        name,
                        node: Some(n),
                        params: Vec::new(),
                        loops: Vec::new(),
                        tries: Vec::new(),
                        decorators: String::new(),
                    });
                    pushed = true;
                }
            }
            "variable_declarator" | "pair" | "assignment_expression" => {
                let value = field(n, "value").or_else(|| field(n, "right"));
                let name = field(n, "name")
                    .or_else(|| field(n, "key"))
                    .or_else(|| field(n, "left"));
                if let (Some(v), Some(name)) = (value, name) {
                    if matches!(
                        v.kind(),
                        "arrow_function" | "function_expression" | "function"
                    ) && matches!(
                        name.kind(),
                        "identifier" | "property_identifier" | "member_expression" | "string"
                    ) {
                        let full = self.t(name);
                        let simple = full
                            .rsplit('.')
                            .next()
                            .unwrap_or(full)
                            .trim_matches(['"', '\'']);
                        // The function's own node: its parameters are read from it.
                        self.push_scope(v, simple.to_string(), true, scopes);
                        // Walk the value only, inside the new scope.
                        self.visit_children(v, scopes, depth);
                        self.pop_scope(scopes);
                        if let Some(nm) = field(n, "name").or_else(|| field(n, "key")) {
                            let _ = nm;
                        }
                        return;
                    }
                }
            }
            "for_statement" | "while_statement" | "for_in_statement" | "do_statement" => {
                if let Some(s) = scopes.last_mut() {
                    s.loops.push(n);
                    loop_pushed = true;
                }
            }
            "try_statement" => {
                if let Some(s) = scopes.last_mut() {
                    s.tries.push(n);
                    try_pushed = true;
                }
            }
            "call" | "call_expression" | "new_expression" if self.targets.is_some() => {
                self.on_ref(n, scopes)
            }
            "call" | "call_expression" | "new_expression" => self.on_call(n, scopes),
            "string" | "template_string" if self.targets.is_none() => {
                self.secrets(n);
                self.url_lead(n);
            }
            _ => {}
        }
        // An Express or Fastify route: its handlers are functions named by it.
        if kind == "call_expression" {
            if let Some(route) = self.route_name(n) {
                self.visit_route(n, &route, scopes, depth);
                return;
            }
        }
        self.visit_children(n, scopes, depth);
        if loop_pushed {
            if let Some(s) = scopes.last_mut() {
                s.loops.pop();
            }
        }
        if try_pushed {
            if let Some(s) = scopes.last_mut() {
                s.tries.pop();
            }
        }
        if pushed {
            self.pop_scope(scopes);
        }
    }

    fn visit_children(&mut self, n: Node<'t>, scopes: &mut Vec<Scope<'t>>, depth: u32) {
        let mut cursor = n.walk();
        let children: Vec<Node<'t>> = n.children(&mut cursor).collect();
        for k in children {
            if k.is_named() {
                self.visit(k, scopes, depth + 1);
            }
        }
    }

    /// The route a JavaScript call declares with a handler written in place, as method and
    /// path: `app.post("/summarize", fn)`, `router.get(...)`, `fastify.put(...)`, or
    /// `fastify.route({ method: "PUT", url: "/b", handler })`. A route already named in the
    /// file gets the call's line (`POST /answer (line 9)`), so two handlers never share one.
    fn route_name(&mut self, call: Node<'t>) -> Option<String> {
        if py(self.lang) {
            return None;
        }
        let f = field(call, "function")?;
        if f.kind() != "member_expression" {
            return None;
        }
        let verb = self.t(field(f, "property")?);
        let args: Vec<Node<'t>> = kids(field(call, "arguments")?)
            .into_iter()
            .filter(|k| k.kind() != "comment")
            .collect();
        let (method, path) = if verb == "route" {
            let [opts] = args.as_slice() else {
                return None;
            };
            if opts.kind() != "object" || !self.member(*opts, "handler").is_some_and(is_function) {
                return None;
            }
            let path = plain_string(self.member_any(*opts, &["url", "path"])?, self.src)?;
            let method = self.member(*opts, "method")?;
            let method = match method.kind() {
                "array" => {
                    let all: Vec<String> = kids(method)
                        .into_iter()
                        .filter_map(|m| plain_string(m, self.src))
                        .collect();
                    (!all.is_empty()).then(|| all.join(","))?
                }
                _ => plain_string(method, self.src)?,
            };
            (method.to_uppercase(), path)
        } else {
            let method = match verb {
                "get" | "post" | "put" | "patch" | "delete" | "options" | "head" | "all" => {
                    verb.to_uppercase()
                }
                "del" => "DELETE".to_string(),
                _ => return None,
            };
            let (first, rest) = args.split_first()?;
            if !rest.iter().any(|a| is_function(*a)) {
                return None;
            }
            (method, plain_string(*first, self.src)?)
        };
        let plain = |s: &str| {
            !s.is_empty()
                && s.len() <= 120
                && s.chars().all(|c| !c.is_control() && !c.is_whitespace())
        };
        if !(path.starts_with('/') || path == "*") || !plain(&path) || !plain(&method) {
            return None;
        }
        let name = format!("{method} {path}");
        if self.routes.insert(name.clone()) {
            return Some(name);
        }
        Some(format!("{name} (line {})", line(call)))
    }

    /// Walks a route's call: each handler it is given in place is a function named by the route;
    /// the rest is walked as usual.
    fn visit_route(
        &mut self,
        call: Node<'t>,
        route: &str,
        scopes: &mut Vec<Scope<'t>>,
        depth: u32,
    ) {
        if let Some(f) = field(call, "function") {
            self.visit(f, scopes, depth + 1);
        }
        let Some(args) = field(call, "arguments") else {
            return;
        };
        for a in kids(args) {
            if is_function(a) {
                self.handler(a, route, scopes, depth + 1);
                continue;
            }
            if a.kind() != "object" {
                self.visit(a, scopes, depth + 1);
                continue;
            }
            for p in kids(a) {
                let value = field(p, "value");
                let is_handler =
                    p.kind() == "pair" && field(p, "key").is_some_and(|k| self.t(k) == "handler");
                match value {
                    Some(v) if is_handler && is_function(v) => {
                        self.handler(v, route, scopes, depth + 2)
                    }
                    _ => self.visit(p, scopes, depth + 2),
                }
            }
        }
    }

    fn handler(&mut self, f: Node<'t>, route: &str, scopes: &mut Vec<Scope<'t>>, depth: u32) {
        self.push_scope(f, route.to_string(), true, scopes);
        self.visit_children(f, scopes, depth);
        self.pop_scope(scopes);
    }

    fn push_scope(
        &mut self,
        n: Node<'t>,
        name: String,
        _assigned: bool,
        scopes: &mut Vec<Scope<'t>>,
    ) {
        let params = field(n, "parameters")
            .or_else(|| field(n, "parameter"))
            .map(|p| self.param_names(p))
            .unwrap_or_default();
        let decorators = n
            .parent()
            .filter(|p| p.kind() == "decorated_definition")
            .map(|p| {
                kids(p)
                    .into_iter()
                    .filter(|k| k.kind() == "decorator")
                    .map(|k| self.t(k))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        scopes.push(Scope {
            is_class: false,
            name,
            node: Some(n),
            params,
            loops: Vec::new(),
            tries: Vec::new(),
            decorators,
        });
        let (qualname, class) = self.qualname(scopes);
        let simple = scopes.last().map(|s| s.name.clone()).unwrap_or_default();
        self.out.functions.push(FuncDef {
            qualname,
            name: simple,
            class,
            start_byte: n.start_byte(),
            end_byte: n.end_byte(),
            start_line: line(n),
            end_line: end_line(n),
        });
    }

    fn pop_scope(&mut self, scopes: &mut Vec<Scope<'t>>) {
        if scopes.len() > 1 {
            scopes.pop();
        }
    }

    fn param_names(&self, params: Node<'t>) -> Vec<String> {
        if params.kind() == "identifier" {
            return vec![self.t(params).to_string()];
        }
        let mut out = Vec::new();
        for p in kids(params) {
            let name = match p.kind() {
                "identifier" => Some(p),
                "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" => {
                    kids(p).into_iter().find(|k| k.kind() == "identifier")
                }
                "default_parameter" | "typed_default_parameter" => field(p, "name"),
                "assignment_pattern" => field(p, "left"),
                "required_parameter" | "optional_parameter" => field(p, "pattern"),
                "object_pattern" => {
                    for q in kids(p) {
                        if q.kind() == "shorthand_property_identifier_pattern" {
                            out.push(self.t(q).to_string());
                        }
                    }
                    None
                }
                _ => None,
            };
            if let Some(n) = name {
                let t = self.t(n);
                if t != "self" && t != "cls" {
                    out.push(t.to_string());
                }
            }
        }
        out
    }

    /// The qualified name of the innermost function, and the class it is a method of.
    fn qualname(&self, scopes: &[Scope<'t>]) -> (String, Option<String>) {
        let named: Vec<&Scope<'t>> = scopes.iter().skip(1).collect();
        if named.is_empty() {
            return ("<module>".to_string(), None);
        }
        let mut parts: Vec<String> = Vec::new();
        for (i, s) in named.iter().enumerate() {
            parts.push(s.name.clone());
            let inner_follows = i + 1 < named.len();
            if py(self.lang) && !s.is_class && inner_follows {
                parts.push("<locals>".to_string());
            }
        }
        // The class whose method this is: the scope just outside a function.
        let class = match named.as_slice() {
            [.., c, f] if c.is_class && !f.is_class => Some(c.name.clone()),
            _ => None,
        };
        (parts.join("."), class)
    }

    // ----- secrets -----

    fn secrets(&mut self, n: Node<'t>) {
        // A string inside a concatenation is read with it.
        if n.parent()
            .is_some_and(|p| p.kind() == "concatenated_string")
        {
            return;
        }
        let raw = self.t(n);
        if raw.len() < 8 {
            return;
        }
        let parent = n.parent();
        // A docstring or a bare string statement is prose, not a value; a dictionary's or
        // object's key is a name.
        if parent.is_some_and(|p| p.kind() == "expression_statement" && p.named_child_count() == 1)
        {
            return;
        }
        if parent.is_some_and(|p| p.kind() == "pair" && field(p, "key") == Some(n)) {
            return;
        }
        let context = parent
            .and_then(|p| match p.kind() {
                "keyword_argument" => field(p, "name"),
                "pair" => field(p, "key"),
                "assignment" => field(p, "left"),
                "variable_declarator" => field(p, "name"),
                "jsx_attribute" => p.named_child(0),
                _ => None,
            })
            .map(|k| self.t(k).trim_matches(['"', '\'']).to_string())
            .or_else(|| self.client_key_argument(n));
        let body = match plain_string(n, self.src) {
            Some(b) => b,
            // An f-string or template string: its literal parts only, each substitution a space,
            // so `Bearer {token}` holds no key.
            None => self.literal_parts(n),
        };
        let probe = match &context {
            Some(name) => format!("{name}=\"{body}\""),
            None => body.clone(),
        };
        let mut kinds: Vec<(u32, String)> = Vec::new();
        let rules = crate::keys::Rules::today();
        for span in crate::keys::find(&probe, context.as_deref(), &rules) {
            let kind = kind_read(&probe, span.start, span.end, span.kind);
            // A locale file's passwords, cards, IBANs and addresses are its translations' text.
            if not_a_key(&probe, span.start, span.end, kind, context.as_deref())
                || crate::keys::not_a_key(&probe, span.start, span.end, kind, context.as_deref())
                || crate::keys::locale_text(self.rel, kind)
            {
                continue;
            }
            let offset = match &context {
                Some(name) => span.start.saturating_sub(name.len() + 2),
                None => span.start,
            };
            let before = body.get(..offset.min(body.len())).unwrap_or("");
            let l = line(n) + before.matches('\n').count() as u32;
            let kind = secret_kind(kind).to_string();
            if !kinds.contains(&(l, kind.clone())) {
                kinds.push((l, kind));
            }
        }
        for (l, kind) in kinds {
            self.out.keys.push(KeyPlace {
                path: self.rel.to_string(),
                line: l,
                kind,
            });
        }
    }

    /// A string literal holding a provider's address: a `provider_url` lead at its first line.
    /// A docstring or a bare string statement is prose, as for `secrets`; comments are never
    /// strings. Each part of a concatenated string is read on its own.
    fn url_lead(&mut self, n: Node<'t>) {
        let bare = |p: Node<'t>| p.kind() == "expression_statement" && p.named_child_count() == 1;
        // The parent, through any parentheses: `("...")` alone is a bare statement too.
        let up = |n: Node<'t>| {
            let mut p = n.parent();
            while let Some(q) = p.filter(|q| q.kind() == "parenthesized_expression") {
                p = q.parent();
            }
            p
        };
        let parent = up(n);
        if parent.is_some_and(bare) {
            return;
        }
        // A part of a concatenated string that is itself a bare statement.
        if parent.is_some_and(|p| p.kind() == "concatenated_string" && up(p).is_some_and(bare)) {
            return;
        }
        let body = match plain_string(n, self.src) {
            Some(b) => b,
            None => self.url_parts(n),
        };
        if let Some((library, priced)) = catalog::url_library(self.lang, &body) {
            self.out.leads.push(LeadOut {
                line: line(n),
                library,
                priced,
                kind: LeadKind::ProviderUrl,
                provider: None,
            });
        }
    }

    /// A string's text for reading an address: each substitution written as `*`, which ends
    /// no host, so `f"https://{name}.openai.azure.com/"` still has its host read whole.
    fn url_parts(&self, n: Node<'t>) -> String {
        let mut out = String::new();
        let mut at = n.start_byte();
        let mut c = n.walk();
        for k in n.children(&mut c) {
            if matches!(k.kind(), "interpolation" | "template_substitution") {
                out.push_str(self.src.get(at..k.start_byte()).unwrap_or(""));
                out.push('*');
                at = k.end_byte();
            }
        }
        out.push_str(self.src.get(at..n.end_byte()).unwrap_or(""));
        out
    }

    /// A string's text with each substitution (`{x}`, `${x}`) replaced by a space.
    fn literal_parts(&self, n: Node<'t>) -> String {
        let mut out = String::new();
        let mut at = n.start_byte();
        let mut c = n.walk();
        for k in n.children(&mut c) {
            if matches!(k.kind(), "interpolation" | "template_substitution") {
                out.push_str(self.src.get(at..k.start_byte()).unwrap_or(""));
                out.push(' ');
                at = k.end_byte();
            }
        }
        out.push_str(self.src.get(at..n.end_byte()).unwrap_or(""));
        out
    }

    // ----- AI calls -----

    fn on_call(&mut self, n: Node<'t>, scopes: &[Scope<'t>]) {
        if self.seen.contains(&n.id()) {
            return;
        }
        let pointed = self.pointed_at(n);
        self.dynamic_import(n);
        *self.self_class.borrow_mut() = scopes
            .iter()
            .rev()
            .find(|s| s.is_class)
            .map(|s| s.name.clone());
        let bound = self.bound_hits(n);
        let bound_sites = self.bound_sites(n, &bound, scopes);
        // An SDK method passed to this call by reference: this call is its site.
        let mut by_reference: Option<Res<'t>> = None;
        let hit = if let (Some((h, _)), Some(_)) = (bound.first(), &bound_sites) {
            Some(h.clone())
        } else {
            // Only a receiver the scan resolves, or a parameter typed with a client class the
            // file imports: a call that merely ends in an SDK's method name (`sms.messages.create`
            // in a file that imports anthropic) is none; the file's import stays a lead.
            let typed = || crate::calls::typed_client(n, self.src, &self.imports);
            let found = match self.callee_path(n).or_else(typed) {
                Some(path) => {
                    if py(self.lang) && (path == "fastapi.FastAPI" || path == "flask.Flask") {
                        self.out.web_app = true;
                    }
                    catalog::classify(self.lang, &path)
                }
                None => {
                    self.web_app_check(n);
                    None
                }
            };
            found.or_else(|| {
                let (h, r) = self.passed_reference(n)?;
                by_reference = Some(r);
                Some(h)
            })
        };
        if let Some(i) = pointed {
            let text = self.line_text(n);
            for at in self.twins(i) {
                let j = self.pointed[at].0;
                self.out.pointed_lines.push((j, text.to_string()));
            }
        }
        match (hit, pointed, bound_sites) {
            // A callee bound to several libraries or providers: one site per library.
            (Some(_), _, Some(sites)) => {
                self.seen.insert(n.id());
                self.out.sites.extend(sites);
                if let Some(i) = pointed {
                    let families: Vec<Family> = bound.iter().map(|(h, _)| h.family).collect();
                    self.scan_matched(i, &families);
                }
            }
            // The catalog knows the call: an entry pointing at it is matched by the scan.
            (Some(hit), _, None) => {
                self.seen.insert(n.id());
                let res = by_reference.or_else(|| {
                    let f = field(n, "function").or_else(|| field(n, "constructor"))?;
                    self.resolve(f)
                });
                let site = self.site(n, &hit, res.as_ref(), scopes);
                self.out.sites.push(site);
                if let Some(i) = pointed {
                    self.scan_matched(i, &[hit.family]);
                }
            }
            (None, Some(i), _) => self.pointed_site(n, i, scopes),
            (None, None, _) => {}
        }
    }

    /// The sites of a call whose callee a switch binds to several values (`bound`): one per
    /// library, each naming every provider its bindings give (`anthropic or openai`, `ollama or
    /// openai`), as their classes and base URLs say, and priced only when every binding is.
    /// `None` when there are no such bindings, or when every binding reads as one library's same
    /// provider: the call is then read once, as its nearest value says.
    fn bound_sites(
        &mut self,
        call: Node<'t>,
        bound: &[(Hit, Res<'t>)],
        scopes: &[Scope<'t>],
    ) -> Option<Vec<SiteOut>> {
        if bound.is_empty() {
            return None;
        }
        let mut sites: Vec<SiteOut> = Vec::new();
        let mut several = false;
        for (h, r) in bound {
            let s = self.site(call, h, Some(r), scopes);
            match sites.iter_mut().find(|x| x.site.library == s.site.library) {
                Some(x) => {
                    if !x.site.provider.split(" or ").any(|p| p == s.site.provider) {
                        x.site.provider = format!("{} or {}", x.site.provider, s.site.provider);
                        several = true;
                    }
                    // Priced only when the audit prices every provider it may go to.
                    x.site.priced &= s.site.priced;
                    for p in s.class_providers {
                        if !x.class_providers.contains(&p) {
                            x.class_providers.push(p);
                        }
                    }
                }
                None => {
                    several |= !sites.is_empty();
                    sites.push(s);
                }
            }
        }
        // Bindings the catalog itself reads as two libraries or providers were always split.
        let distinct: HashSet<(&str, Option<&str>)> =
            bound.iter().map(|(h, _)| (h.library, h.provider)).collect();
        (several || distinct.len() >= 2).then_some(sites)
    }

    /// An SDK method passed to `call` by reference (`retry(client.chat.completions.create,
    /// **kw)`, `functools.partial(client.converse, ...)`, `asyncio.to_thread(...)`): the
    /// catalog's reading of the first argument that is one, and its resolution. `call` is then
    /// the method's call site, read with its own arguments.
    fn passed_reference(&self, call: Node<'t>) -> Option<(Hit, Res<'t>)> {
        let list = field(call, "arguments")?;
        kids(list).into_iter().find_map(|a| {
            let v = if a.kind() == "keyword_argument" {
                field(a, "value")?
            } else {
                a
            };
            let v = unwrap(v);
            if !matches!(v.kind(), "attribute" | "member_expression" | "identifier") {
                return None;
            }
            let r = self.resolve(v)?;
            catalog::classify(self.lang, &r.path).map(|h| (h, r))
        })
    }

    /// The catalog's reading of each binding of a callee bound to several values by a switch
    /// (see `bindings`), when two or more are a library's; empty otherwise. Two bindings of one
    /// library may still name two providers, by their classes (LangChain's) or their base URLs:
    /// `bound_sites` reads each.
    fn bound_hits(&self, call: Node<'t>) -> Vec<(Hit, Res<'t>)> {
        let hits: Vec<(Hit, Res<'t>)> = self
            .bindings(call)
            .into_iter()
            .filter_map(|r| catalog::classify(self.lang, &r.path).map(|h| (h, r)))
            .collect();
        if hits.len() >= 2 {
            hits
        } else {
            Vec::new()
        }
    }

    /// The resolutions of a callee whose name (`completion`, `client`, `self.client`) is given
    /// two values or more in the branches of an `if`, `elif`, `else`, `switch` or `match`, or by
    /// a conditional expression (`X() if c else Y()`): one per value, the name read as that
    /// value. Empty when the name has one binding at the call.
    fn bindings(&self, call: Node<'t>) -> Vec<Res<'t>> {
        let Some(f) = field(call, "function").or_else(|| field(call, "constructor")) else {
            return Vec::new();
        };
        let Some(key) = self.root_name(f) else {
            return Vec::new();
        };
        let values = self.branch_values(&key, call);
        let mut out = Vec::new();
        for v in values {
            self.pinned.borrow_mut().insert(key.clone(), v);
            let r = self.resolve(f);
            self.pinned.borrow_mut().remove(&key);
            out.extend(r);
        }
        out
    }

    /// The name a callee starts from, as `assigns` keys it: `client` in
    /// `client.chat.completions.create`, `self.client` in `self.client.messages.create`.
    fn root_name(&self, n: Node<'t>) -> Option<String> {
        let mut n = n;
        for _ in 0..32 {
            n = unwrap(n);
            match n.kind() {
                "identifier" => return Some(self.t(n).to_string()),
                "attribute" | "member_expression" => {
                    let obj = unwrap(field(n, "object")?);
                    if obj.kind() == "this" || matches!(self.t(obj), "self" | "cls") {
                        let prop = field(n, "attribute").or_else(|| field(n, "property"))?;
                        return Some(format!("self.{}", self.t(prop)));
                    }
                    n = obj;
                }
                _ => return None,
            }
        }
        None
    }

    /// The values `key` may hold at `at`, when a switch chooses among them: those given before
    /// `at` in its function, else at the top level, else anywhere; a conditional expression's
    /// two branches each count. Empty unless one of them sits in a branch and there are two or
    /// more (a name given one value after another holds the nearest, as `res_name` reads it).
    fn branch_values(&self, key: &str, at: Node<'t>) -> Vec<Node<'t>> {
        let Some(values) = self.assigns.get(key) else {
            return Vec::new();
        };
        if values.len() < 2 && !values.iter().any(|v| conditional(*v).is_some()) {
            return Vec::new();
        }
        if values.len() > 8 {
            return Vec::new();
        }
        let here = enclosing_fn(at);
        let before: Vec<Node<'t>> = values
            .iter()
            .copied()
            .filter(|v| {
                here.is_some() && enclosing_fn(*v) == here && v.start_byte() < at.start_byte()
            })
            .collect();
        let top: Vec<Node<'t>> = values
            .iter()
            .copied()
            .filter(|v| enclosing_fn(*v).is_none())
            .collect();
        let candidates = if !before.is_empty() {
            before
        } else if !top.is_empty() {
            top
        } else {
            values.clone()
        };
        let mut out = Vec::new();
        let mut branched = false;
        for v in candidates {
            if let Some((a, b)) = conditional(v) {
                out.push(a);
                out.push(b);
                branched = true;
                continue;
            }
            branched |= in_branch(v);
            out.push(v);
        }
        if branched && out.len() >= 2 {
            out
        } else {
            Vec::new()
        }
    }

    fn web_app_check(&mut self, _n: Node<'t>) {}

    /// The `--add` entry pointing at this call: on the line it starts on, with its callee as
    /// written, whitespace removed. Only the first matching call on a line counts, for each entry.
    /// Entries with the same line and callee point at the same call: the first is returned, and
    /// the others are matched with it. The checks then compare the line with each entry's text.
    /// One look-up in the entries' groups, so the work stays in step with the calls.
    fn pointed_at(&mut self, call: Node<'t>) -> Option<usize> {
        if self.groups.is_empty() {
            return None;
        }
        let f = field(call, "function").or_else(|| field(call, "constructor"))?;
        let key = (line(call), callee_key(self.t(f)));
        if self.matched.contains(&key) {
            return None;
        }
        let first = *self.groups.get(&key)?.first()?;
        self.matched.insert(key);
        Some(self.pointed[first].0)
    }

    /// The line a node starts on, as written, trimmed at both ends. Lines end at `\n`, as the
    /// parser counts them; a CRLF line's `\r` goes with the trimming.
    fn line_text(&self, n: Node<'t>) -> &'t str {
        let at = n.start_byte();
        let start = self
            .src
            .get(..at)
            .and_then(|s| s.rfind('\n'))
            .map_or(0, |i| i + 1);
        let end = self
            .src
            .get(at..)
            .and_then(|s| s.find('\n'))
            .map_or(self.src.len(), |i| at + i);
        self.src.get(start..end).unwrap_or("").trim()
    }

    /// The `--add` entry `index` and the entries with its line and callee, in the file's order:
    /// their places in `pointed`.
    fn twins(&self, index: usize) -> Vec<usize> {
        self.group_of
            .get(&index)
            .and_then(|key| self.groups.get(key))
            .cloned()
            .unwrap_or_default()
    }

    /// The catalog knows the call `--add` entry `index` points at: it and its twins are matched
    /// by the scan, with the family the catalog read the call as (for a callee bound to several,
    /// the entry's own when it is one of them).
    fn scan_matched(&mut self, index: usize, families: &[Family]) {
        for at in self.twins(index) {
            let (i, p) = (self.pointed[at].0, &self.pointed[at].1);
            let family = if families.contains(&p.family) {
                p.family
            } else {
                families[0]
            };
            self.out.pointed.push((i, FoundBy::Scan));
            self.out.scan_families.push((i, family));
        }
    }

    /// The sites of a call the catalog does not know: one for the `--add` entry `index` and one
    /// for each of its twins, each read as its entry says. The checks keep one of them.
    fn pointed_site(&mut self, call: Node<'t>, index: usize, scopes: &[Scope<'t>]) {
        let pointed = self.pointed;
        self.seen.insert(call.id());
        let f = field(call, "function").or_else(|| field(call, "constructor"));
        let res = f.and_then(|f| self.resolve(f));
        // What the scan knows of the call's client: the class it was made from.
        let made = res
            .as_ref()
            .and_then(|r| r.ctor)
            .and_then(|c| self.callee_path(c))
            .map(|p| format!("{p}()"))
            .unwrap_or_default();
        for at in self.twins(index) {
            let (i, p) = (pointed[at].0, &pointed[at].1);
            // The provider the catalog gives the library; where it fixes none, the site works it
            // out from the client's class and the model, as for a call the catalog knows.
            let hit = Hit {
                family: p.family,
                library: p.library,
                provider: p.provider,
                method: p.method.clone(),
                class: catalog::class_of(&made).to_string(),
                base: made.clone(),
            };
            let mut site = self.site(call, &hit, res.as_ref(), scopes);
            site.site.found_by = FoundBy::Agent;
            site.site.priced &= p.priced && !p.without_lead;
            site.site.reason = p.reason.clone();
            site.site.without_lead = p.without_lead;
            if let Some(name) = &p.package {
                site.site.library = name.clone();
            }
            site.from_addition = Some(i);
            self.out.sites.push(site);
            self.out.pointed.push((i, FoundBy::Agent));
        }
    }

    /// The AI library a dynamic import of its name loads: JavaScript's `import("openai")`,
    /// Python's `importlib.import_module("openai")` or `__import__("openai")`.
    fn dynamic_module(&self, call: Node<'t>) -> Option<String> {
        let f = field(call, "function")?;
        let dynamic = if py(self.lang) {
            let callee: String = self.t(f).chars().filter(|c| !c.is_whitespace()).collect();
            callee == "__import__"
                || callee == "importlib.import_module"
                || self
                    .imports
                    .get(&callee)
                    .is_some_and(|p| p == "importlib.import_module")
        } else {
            f.kind() == "import"
        };
        if !dynamic {
            return None;
        }
        let first = field(call, "arguments").and_then(|a| kids(a).first().copied())?;
        let module = plain_string(first, self.src)?;
        catalog::lead_library(self.lang, &module).map(|_| module)
    }

    /// `importlib.import_module("m")`, `__import__("m")`, or JavaScript's `import("m")`: a lead
    /// when `m` is an AI library.
    fn dynamic_import(&mut self, call: Node<'t>) {
        let Some(f) = field(call, "function") else {
            return;
        };
        let dynamic = if py(self.lang) {
            let callee: String = self.t(f).chars().filter(|c| !c.is_whitespace()).collect();
            // By what the name resolves to, so `import_module as load` counts too.
            callee == "__import__"
                || callee == "importlib.import_module"
                || self.callee_path(call).as_deref() == Some("importlib.import_module")
        } else {
            f.kind() == "import"
        };
        if !dynamic {
            return;
        }
        let module = field(call, "arguments")
            .and_then(|a| kids(a).first().copied())
            .and_then(|a| plain_string(a, self.src));
        if let Some(m) = module {
            self.lead(&m, call);
        }
    }

    fn site(
        &mut self,
        call: Node<'t>,
        hit: &Hit,
        res: Option<&Res<'t>>,
        scopes: &[Scope<'t>],
    ) -> SiteOut {
        let args = self.args(call);
        let ctor = res.and_then(|r| r.ctor);
        let ctor_args = ctor.map(|c| self.args(c)).unwrap_or_default();
        let chain = res.map(|r| r.chain.clone()).unwrap_or_default();
        // `client.with_options(timeout=...)`, `client.chats.create(model=...)`: the calls chained
        // after the constructor.
        let chained: Vec<Args<'t>> = chain.iter().map(|c| self.args(*c)).collect();

        let (model_node, provider_hint) = self.model_node(hit, &args, &ctor_args);
        // A chat object's model is given where it is made (`chats.create(model=...)`).
        let model_node = model_node.or_else(|| chained.iter().find_map(|a| a.get("model")));
        let model = model_node
            .map(|m| self.model_ref(m))
            .unwrap_or(ModelRef::Unknown);
        let model_literal = match &model {
            ModelRef::Literal(s) => Some(s.clone()),
            ModelRef::Constant {
                literal: Some(s), ..
            } => Some(s.clone()),
            _ => None,
        };
        let class_provider = self.provider(hit, &model, provider_hint);
        let provider = self
            .base_url_provider(hit, &ctor_args, &chained)
            .unwrap_or_else(|| class_provider.clone());

        let stream = hit.method.to_ascii_lowercase().contains("stream")
            || args
                .get("stream")
                .is_some_and(|v| matches!(self.t(v), "True" | "true"));

        let (mut answer, schema, schema_name, tools) = self.answer(hit, &args, &chain);

        let (qualname, class) = self.qualname(scopes);
        let scope = scopes.last();
        let func_node = scopes
            .iter()
            .rev()
            .find(|s| !s.is_class)
            .and_then(|s| s.node);
        let (func_bytes, func_lines) = match func_node {
            Some(f) => ((f.start_byte(), f.end_byte()), (line(f), end_line(f))),
            None => ((0, self.src.len()), (1, end_line(self.tree.root_node()))),
        };
        let func_text = self.src.get(func_bytes.0..func_bytes.1).unwrap_or("");
        let params: Vec<String> = scopes
            .iter()
            .rev()
            .find(|s| !s.is_class && s.node.is_some())
            .map(|s| s.params.clone())
            .unwrap_or_default();

        let (system, sys_scope) = self.system_prompt(hit, &args, &ctor_args, func_bytes);
        // A system prompt written outside the function (a module constant): its lines.
        let prompt_lines = system
            .map(|s| self.in_function(s, func_bytes))
            .filter(|v| v.start_byte() < func_bytes.0 || v.end_byte() > func_bytes.1)
            .map(|v| (line(v), end_line(v)));
        let prompt_hash = system
            .and_then(|s| self.string_of_in(s, func_bytes))
            .and_then(|text| {
                cledion_traces::process_key(None, None, Some(&text))
                    .and_then(|k| k.strip_prefix("template:").map(str::to_string))
            });
        let user_text_in_system = sys_scope
            .map(|s| self.user_text_in(s, &params, func_bytes))
            .unwrap_or(false);

        let temperature = self
            .setting(&args, &ctor_args, &["temperature"])
            .and_then(|v| number(v, self.src));
        let max_output_tokens = self
            .setting(
                &args,
                &ctor_args,
                &[
                    "max_tokens",
                    "max_completion_tokens",
                    "max_output_tokens",
                    "maxTokens",
                    "maxOutputTokens",
                    "maxCompletionTokens",
                    "num_predict",
                    "maxTokensToSample",
                ],
            )
            .and_then(|v| number(v, self.src))
            .filter(|v| *v >= 0.0)
            .map(|v| v as u64);
        // A JavaScript call's request options: the argument after its body (`create(body, {
        // timeout })`, `submitToolOutputs(threadId, runId, body, { timeout })`).
        let request_options = if py(self.lang) {
            None
        } else {
            self.request_options(&args, &hit.method)
        };
        let (options, options_unread) = match request_options {
            Some(o) if o.kind() == "object" => {
                let (named, spread) = self.object_pairs(o);
                (
                    Args {
                        named,
                        spread,
                        ..Args::default()
                    },
                    false,
                )
            }
            Some(_) => (Args::default(), true),
            None => (Args::default(), false),
        };
        // In the request options, a timeout; an abort signal there is a cancellation.
        let timeout_node = args
            .any(&["timeout", "request_timeout", "abortSignal", "signal"])
            .or_else(|| options.any(&["timeout"]))
            .or_else(|| {
                chained
                    .iter()
                    .find_map(|a| a.any(&["timeout", "request_timeout", "timeoutMs"]))
            })
            .or_else(|| ctor_args.any(&["timeout", "request_timeout", "timeoutMs"]));
        // Where else an SDK takes one: an HTTP client, HTTP options, a botocore `Config` with a
        // timeout, a module setting, a Bedrock command's sending client (see `reads.rs`).
        let elsewhere = self.timeout_elsewhere(hit, call, &args, &ctor_args);
        let timeout_node = timeout_node.or(match elsewhere {
            Elsewhere::Set(v) => Some(v),
            _ => None,
        });
        // `timeout=None` turns the SDK's timeout off: no timeout.
        let timeout_node =
            timeout_node.filter(|v| !matches!(self.t(unwrap(*v)), "None" | "null" | "undefined"));
        // A client made in another module and imported here: what its constructor there says.
        let shared = if ctor.is_none() {
            self.shared_timeout(call)
        } else {
            None
        };
        let timeout_set = timeout_node.is_some() || shared.is_some_and(|t| t.set);
        let timeout = match timeout_node {
            Some(v) => number(v, self.src),
            None => shared.and_then(|t| t.value),
        };
        // A client the scan did not see made: a client's method (or an entry's call) with no
        // constructor followed. Its timeout, if any, is set where the scan cannot read it.
        let client_unseen =
            ctor.is_none() && shared.is_none() && (hit.base.ends_with("()") || hit.base.is_empty());
        // openai-node and the Anthropic SDK take the timeout in the request options, never in
        // the body: a spread there carries none.
        let body_carries =
            py(self.lang) || !matches!(hit.family, Family::OpenAi | Family::Anthropic);
        let timeout_may_be_set = !timeout_set
            && (args.named_splat
                || (args.body_spread && body_carries)
                || options.spread
                || options_unread
                || ctor_args.spread
                || chained.iter().any(|a| a.spread)
                || client_unseen
                || matches!(elsewhere, Elsewhere::Unknown)
                || shared.is_some_and(|t| t.may_be_set));
        let retries = args
            .any(&["max_retries", "num_retries", "maxRetries"])
            .or_else(|| ctor_args.any(&["max_retries", "num_retries", "maxRetries"]))
            .and_then(|v| number(v, self.src))
            .filter(|v| *v >= 0.0)
            .map(|v| v as u64);

        let call_line = line(call);
        let (result_names, use_lines) = self.uses(call, func_bytes);
        let after: String = func_text
            .lines()
            .enumerate()
            .filter(|(i, _)| (func_lines.0 + *i as u32) > end_line(call))
            .map(|(_, l)| l)
            .filter(|l| result_names.iter().any(|n| mentions(l, n)))
            .collect::<Vec<_>>()
            .join("\n");
        let string_parsed = string_cut(&after, py(self.lang));
        // Text a helper of the file parses: its shape is the helper's, unread.
        if answer.shape == AnswerShape::FreeText && self.handed_to_parser(&after, &result_names) {
            answer.shape = AnswerShape::Unknown;
        }
        let validated = matches!(
            hit.method.as_str(),
            "chat.completions.parse"
                | "beta.chat.completions.parse"
                | "responses.parse"
                | "messages.parse"
                | "structured_predict"
                | "generateObject"
                | "streamObject"
        ) || chain.iter().any(|c| {
            self.callee_path(*c).is_some_and(|p| {
                p.ends_with("with_structured_output") || p.ends_with("withStructuredOutput")
            })
        }) || (hit.family == Family::Vercel
            && self
                .sdk_output(&args)
                .is_some_and(|(kind, _)| kind != "text"))
            || validates(func_text, py(self.lang));

        // A tool runner loops the model over the tools' results itself.
        let runs_tools = ["tool_runner", "toolRunner", "runTools"]
            .iter()
            .any(|m| hit.method.ends_with(m));
        let in_loop =
            runs_tools || scope.is_some_and(|s| s.loops.iter().any(|l| self.feeds_back(*l, &args)));
        let retries_unbounded = scope.is_some_and(|s| {
            let forever = s.loops.iter().any(|l| self.forever(*l));
            // A caught error that goes round the loop again: an agent's loop that re-raises or
            // returns retries nothing.
            let tried = s.tries.iter().any(|t| {
                s.loops.iter().any(|l| contains(*l, *t)) && crate::flags::goes_round(*t, self.src)
            });
            (forever && tried) || unbounded_decorator(&s.decorators)
        });

        let images = images_in(func_text) || images_in(self.t(call));
        let prompt_files = template_paths(func_text);

        let facts = CodeFacts {
            temperature,
            max_output_tokens,
            tools,
            images,
            in_loop,
            calls_in_function: 1,
            validated,
            string_parsed,
            timeout,
            timeout_set,
            timeout_may_be_set,
            retries,
            retries_unbounded,
            user_text_in_system,
        };
        let model_line = model_node.filter(|_| model_literal.is_some()).map(line);
        // A call is priced only when the audit prices its method and the provider its label names,
        // for an SDK's own client and a framework's class alike: `OpenAI` or `ChatOpenAI` pointed
        // at Groq, at a local server or at an address the kit does not know is not priced. The
        // class's provider still picks the tracer's guide (`class_providers`).
        let priced = catalog::priced(hit.library, &hit.method) && catalog::label_priced(&provider);
        SiteOut {
            site: CallSite {
                path: self.rel.to_string(),
                function: qualname,
                line: call_line,
                provider,
                library: hit.library.to_string(),
                method: hit.method.clone(),
                model,
                answer,
                stream,
                prompt_hash,
                facts,
                found_by: FoundBy::Scan,
                priced,
                reason: None,
                without_lead: false,
            },
            schema,
            func_bytes,
            func_lines,
            call_lines: (call_line, end_line(call)),
            call_byte: call.start_byte(),
            call_end: call.end_byte(),
            func_name: scopes
                .iter()
                .rev()
                .find(|s| !s.is_class)
                .map(|s| s.name.clone())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "<module>".into()),
            func_class: class,
            use_lines,
            prompt_files,
            prompt_lines,
            schema_name,
            model_literal,
            model_line,
            from_addition: None,
            client_from: self.client_source(call),
            class_providers: vec![class_provider],
        }
    }

    /// The file that made the client a call is made on, when the call's object is a name this
    /// file imported from it (`openai.chat.completions.create` after `import { openai }`).
    fn client_source(&self, call: Node<'t>) -> Option<String> {
        self.shared_client(call).map(|s| s.file.clone())
    }

    /// What the constructor of the client a call is made on says of a timeout, when the client
    /// was made in another module and imported here.
    fn shared_timeout(&self, call: Node<'t>) -> Option<ClientTimeout> {
        self.shared_client(call).map(|s| s.timeout)
    }

    /// The imported client a call is made on: the name at the root of its callee, when another
    /// module makes a client of it (or a factory that returns one).
    fn shared_client(&self, call: Node<'t>) -> Option<&SharedClient> {
        let mut n = unwrap(field(call, "function").or_else(|| field(call, "constructor"))?);
        // A name given the client (`client = get_client()`) is followed to its value.
        for _ in 0..32 {
            n = match n.kind() {
                "identifier" => {
                    let name = self.t(n);
                    if let Some(shared) = self.clients.get(name) {
                        return Some(shared);
                    }
                    unwrap(self.value_before(name, n)?)
                }
                "attribute" | "member_expression" => unwrap(field(n, "object")?),
                "call" | "call_expression" => unwrap(field(n, "function")?),
                _ => return None,
            };
        }
        None
    }

    /// A setting given on the call, or in its config object, or on the client's constructor.
    fn setting(&self, args: &Args<'t>, ctor: &Args<'t>, names: &[&str]) -> Option<Node<'t>> {
        args.any(names)
            .or_else(|| {
                args.any(&[
                    "config",
                    "generation_config",
                    "generationConfig",
                    "options",
                    "inferenceConfig",
                    "providerOptions",
                ])
                .and_then(|c| self.member_any(c, names))
            })
            .or_else(|| ctor.any(names))
            .or_else(|| {
                ctor.any(&["generation_config", "model_kwargs", "options"])
                    .and_then(|c| self.member_any(c, names))
            })
    }

    fn model_node(
        &self,
        hit: &Hit,
        args: &Args<'t>,
        ctor: &Args<'t>,
    ) -> (Option<Node<'t>>, Option<String>) {
        match hit.family {
            // The Claude Agent SDK's model is in its options: `query(options=...)`, or the
            // client's (`ClaudeSDKClient(options)`).
            Family::Anthropic if catalog::agent_sdk(hit.library) => (
                args.get("options")
                    .or_else(|| ctor.get("options"))
                    .or_else(|| ctor.positional.first().copied())
                    .and_then(|o| self.member(o, "model")),
                None,
            ),
            Family::OpenAi
            | Family::Anthropic
            | Family::LiteLlm
            | Family::Ollama
            | Family::GoogleGenai => (args.get("model"), None),
            Family::Bedrock | Family::BedrockCommand => (args.any(&["modelId", "model_id"]), None),
            // `@google/generative-ai`'s constructor takes the key: the model is given to
            // `getGenerativeModel({ model })`, a call chained after it.
            Family::GenerativeModel if hit.library == "@google/generative-ai" => (None, None),
            Family::GenerativeModel => (
                ctor.positional
                    .first()
                    .copied()
                    .or_else(|| ctor.any(&["model_name", "model"])),
                None,
            ),
            Family::LangChain => {
                let agent = matches!(
                    hit.class.as_str(),
                    "create_agent" | "create_react_agent" | "createAgent" | "createReactAgent"
                );
                if hit.class == "init_chat_model" || agent {
                    let given = if py(self.lang) {
                        ctor.positional
                            .first()
                            .copied()
                            .or_else(|| ctor.get("model"))
                    } else {
                        ctor.any(&["model", "llm"])
                    };
                    // An agent given a model object: that object's model, and its class's
                    // provider.
                    if let Some((model, provider)) = given
                        .filter(|_| agent)
                        .and_then(|g| self.lc_model_object(g))
                    {
                        return (model, Some(provider.to_string()));
                    }
                    let hint = ctor
                        .get("model_provider")
                        .and_then(|p| plain_string(p, self.src));
                    (given, hint)
                } else {
                    (
                        ctor.any(&["model", "model_name", "model_id", "modelName", "modelId"]),
                        None,
                    )
                }
            }
            Family::LlamaIndex => (ctor.any(&["model", "model_name"]), None),
            Family::Vercel => {
                // An agent's model is given where it is made (`new ToolLoopAgent({ model })`).
                let Some(m) = args.get("model").or_else(|| ctor.get("model")) else {
                    return (None, None);
                };
                let m = self.through_name(m);
                if matches!(m.kind(), "call_expression") {
                    // `openai("gpt-x")`, `anthropic.messages("…")`: the provider by its package.
                    let pkg = self.callee_path(m).map(|p| package_of(&p).to_string());
                    let first = field(m, "arguments").and_then(|a| kids(a).first().copied());
                    return (first, pkg);
                }
                (Some(m), None)
            }
        }
    }

    fn model_ref(&self, n: Node<'t>) -> ModelRef {
        let n = unwrap(n);
        if let Some(s) = plain_string(n, self.src) {
            return literal_model(&s);
        }
        if let Some(setting) = self.setting_name(n) {
            return ModelRef::Setting(setting);
        }
        if n.kind() == "identifier" {
            let name = self.t(n).to_string();
            if let Some(v) = self.single_value(&name) {
                let v = unwrap(v);
                if let Some(setting) = self.setting_name(v) {
                    return ModelRef::Setting(setting);
                }
                // A constant is a name given a string once; one given anything else (a setting
                // read, a state's field) is a variable whose value is not known.
                return match plain_string(v, self.src) {
                    Some(s) => ModelRef::Constant {
                        name,
                        literal: Some(s).filter(|s| model_id_shaped(s)),
                    },
                    None => ModelRef::Variable(name),
                };
            }
            if self.assigns.contains_key(&name) {
                return ModelRef::Variable(name);
            }
        }
        ModelRef::Unknown
    }

    /// `os.environ["X"]`, `os.environ.get("X", …)`, `os.getenv("X", …)`, `process.env.X`,
    /// `process.env["X"]`, and those with a fallback (`?? "m"`, `|| "m"`).
    fn setting_name(&self, n: Node<'t>) -> Option<String> {
        let n = unwrap(n);
        match n.kind() {
            "subscript" | "subscript_expression" => {
                let obj = field(n, "value").or_else(|| field(n, "object"))?;
                let idx = field(n, "subscript").or_else(|| field(n, "index"))?;
                let o = self.t(obj);
                if o == "os.environ" || o == "environ" || o == "process.env" {
                    return plain_string(idx, self.src);
                }
                None
            }
            "call" => {
                let f = self.t(field(n, "function")?);
                if matches!(f, "os.getenv" | "getenv" | "os.environ.get" | "environ.get") {
                    let args = self.args(n);
                    return args
                        .positional
                        .first()
                        .and_then(|a| plain_string(*a, self.src));
                }
                None
            }
            "member_expression" => {
                let obj = field(n, "object")?;
                if self.t(obj) == "process.env" {
                    return Some(self.t(field(n, "property")?).to_string());
                }
                None
            }
            "boolean_operator" | "binary_expression" => {
                let left = field(n, "left")?;
                self.setting_name(left)
            }
            _ => None,
        }
    }

    /// For a client that speaks OpenAI's API (the OpenAI SDK's, LangChain's and LlamaIndex's
    /// OpenAI classes) made with a base URL, on its constructor or through `with_options`: the
    /// provider the address names, `self-hosted` for a local one, `openai-compatible (base URL
    /// <host>)` for another host, `openai-compatible (base URL from <name>)` when it comes from a
    /// setting or a name (whatever address the code writes as the setting's default), and
    /// `openai-compatible (base URL not read)` otherwise. `None` with no base URL seen: the
    /// client's own provider stands.
    fn base_url_provider(
        &self,
        hit: &Hit,
        ctor: &Args<'t>,
        chained: &[Args<'t>],
    ) -> Option<String> {
        let speaks_openai = match hit.family {
            Family::OpenAi => hit.library == "openai" && hit.provider == Some("openai"),
            Family::LangChain => catalog::langchain_provider(&hit.class) == Some("openai"),
            Family::LlamaIndex => catalog::llama_provider(&hit.base) == "openai",
            _ => false,
        };
        if !speaks_openai {
            return None;
        }
        const KEYS: &[&str] = &[
            "base_url",
            "baseURL",
            "api_base",
            "openai_api_base",
            "basePath",
        ];
        let node = chained
            .iter()
            .rev()
            .find_map(|a| a.any(KEYS))
            .or_else(|| ctor.any(KEYS))
            .or_else(|| {
                ctor.get("configuration")
                    .and_then(|c| self.member_any(c, KEYS))
            })?;
        if matches!(self.t(unwrap(node)), "None" | "null" | "undefined") {
            return None;
        }
        let mut found = BaseUrl::default();
        self.base_url_parts(node, 0, &mut found);
        let compatible = |what: &str| format!("openai-compatible (base URL {what})");
        // A setting read, or a name read before an address it falls back to: the setting
        // decides where the prompts go, whatever address the code writes as its default.
        if let Some(name) = found.setting.or(found.fallback_of) {
            return Some(compatible(&format!("from {name}")));
        }
        Some(match (found.address, found.names.last()) {
            (Some(url), _) => match catalog::provider_of_base_url(&url) {
                Some(p) => p.to_string(),
                None => match catalog::base_url_host(&url) {
                    Some(host) => compatible(&host),
                    None => compatible("not read"),
                },
            },
            (None, Some(name)) => compatible(&format!("from {name}")),
            (None, None) => compatible("not read"),
        })
    }

    /// What a base URL's expression is made of: the first address written in it (a literal, a
    /// default after `or`, `||` or `??`, `os.getenv`'s second argument, a parameter's default),
    /// the setting it reads, and the names it goes through, outermost first. A piece of text with
    /// no host (`"/v1"`) is no address.
    fn base_url_parts(&self, n: Node<'t>, depth: u32, found: &mut BaseUrl) {
        if depth > 8 || found.address.is_some() {
            return;
        }
        let n = unwrap(n);
        if let Some(s) = plain_string(n, self.src) {
            if catalog::address_host(&s).is_some() {
                found.address = Some(s);
            }
            return;
        }
        if matches!(n.kind(), "string" | "template_string") {
            // `f"https://{name}.openai.azure.com"` names its provider; `f"http://{host}:8000"`
            // is read through what it puts in.
            let s = self.url_parts(n);
            let named = catalog::provider_of_base_url(&s).is_some()
                || catalog::address_host(&s).is_some_and(|h| !h.contains('*'));
            if named {
                found.address = Some(s);
                return;
            }
            for k in kids(n) {
                if matches!(k.kind(), "interpolation" | "template_substitution") {
                    for inner in kids(k) {
                        self.base_url_parts(inner, depth + 1, found);
                    }
                }
            }
            return;
        }
        if let Some(env) = self.setting_name(n) {
            if found.setting.is_none() {
                found.setting = Some(env);
            }
        }
        match n.kind() {
            // `x or "http://..."`, `x || "http://..."`, `x ?? "http://..."`: when `x` is a name
            // that gives no address here (a setting's attribute, a parameter that defaults to
            // `None`), the address after it is only its default.
            "boolean_operator" | "binary_expression"
                if field(n, "operator")
                    .is_some_and(|o| matches!(self.t(o), "or" | "||" | "??")) =>
            {
                let (Some(left), Some(right)) = (field(n, "left"), field(n, "right")) else {
                    return;
                };
                let named = found.names.len();
                self.base_url_parts(left, depth + 1, found);
                if found.address.is_none() && found.fallback_of.is_none() {
                    found.fallback_of =
                        found.names.get(named..).and_then(<[String]>::last).cloned();
                }
                self.base_url_parts(right, depth + 1, found);
            }
            // `os.getenv("X", "http://...")`, `os.environ.get("X", "http://...")`.
            "call" => {
                let args = self.args(n);
                let default = args
                    .positional
                    .get(1)
                    .copied()
                    .or_else(|| args.get("default"));
                if let Some(d) = default {
                    self.base_url_parts(d, depth + 1, found);
                }
            }
            "boolean_operator"
            | "binary_expression"
            | "conditional_expression"
            | "ternary_expression" => {
                for side in kids(n) {
                    self.base_url_parts(side, depth + 1, found);
                }
            }
            "identifier" | "shorthand_property_identifier" => {
                let name = self.t(n);
                found.name(name);
                if let Some(v) = self
                    .value_before(name, n)
                    .or_else(|| self.parameter_default(name, n))
                {
                    self.base_url_parts(v, depth + 1, found);
                }
            }
            "attribute" | "member_expression" => {
                if found.setting.is_none() {
                    found.name(self.t(n));
                }
                let (Some(obj), Some(prop)) = (
                    field(n, "object"),
                    field(n, "attribute").or_else(|| field(n, "property")),
                ) else {
                    return;
                };
                if obj.kind() == "this" || matches!(self.t(obj), "self" | "cls") {
                    let key = format!("self.{}", self.t(prop));
                    if let Some(v) = self.value_before(&key, n) {
                        self.base_url_parts(v, depth + 1, found);
                    }
                }
            }
            _ => {}
        }
    }

    /// The value `name` was last given before `at` in `at`'s function, else at the top level,
    /// else its only value in the file.
    fn value_before(&self, name: &str, at: Node<'t>) -> Option<Node<'t>> {
        let values = self.assigns.get(name)?;
        if values.len() > MAX_VALUES_FOLLOWED {
            return None;
        }
        let here = enclosing_fn(at);
        values
            .iter()
            .rev()
            .find(|v| {
                here.is_some() && enclosing_fn(**v) == here && v.start_byte() < at.start_byte()
            })
            .or_else(|| values.iter().find(|v| enclosing_fn(**v).is_none()))
            .or(match values.as_slice() {
                [one] => Some(one),
                _ => None,
            })
            .copied()
    }

    /// The default of the parameter `name` of the function `at` sits in:
    /// `def __init__(self, base_url="...")`, `constructor(baseURL = "...")`.
    fn parameter_default(&self, name: &str, at: Node<'t>) -> Option<Node<'t>> {
        let mut up = at.parent();
        let f = loop {
            let p = up?;
            if field(p, "parameters").is_some() || field(p, "parameter").is_some() {
                break p;
            }
            up = p.parent();
        };
        let params = field(f, "parameters").or_else(|| field(f, "parameter"))?;
        kids(params).into_iter().find_map(|p| {
            let (n, v) = match p.kind() {
                "default_parameter" | "typed_default_parameter" => {
                    (field(p, "name"), field(p, "value"))
                }
                "assignment_pattern" => (field(p, "left"), field(p, "right")),
                "required_parameter" | "optional_parameter" => {
                    (field(p, "pattern"), field(p, "value"))
                }
                _ => return None,
            };
            match (n, v) {
                (Some(n), Some(v)) if self.t(n) == name => Some(v),
                _ => None,
            }
        })
    }

    fn provider(&self, hit: &Hit, model: &ModelRef, hint: Option<String>) -> String {
        if let Some(p) = hit.provider {
            return p.to_string();
        }
        let literal = match model {
            ModelRef::Literal(s)
            | ModelRef::Constant {
                literal: Some(s), ..
            } => Some(s.as_str()),
            _ => None,
        };
        let found = match hit.family {
            Family::LangChain => catalog::langchain_provider(&hit.class)
                .map(str::to_string)
                .or_else(|| {
                    hint.as_deref()
                        .and_then(|h| catalog::provider_of_model(&format!("{h}/x")))
                        .map(str::to_string)
                })
                .or_else(|| {
                    literal
                        .and_then(catalog::provider_of_model)
                        .map(str::to_string)
                }),
            Family::LlamaIndex => Some(catalog::llama_provider(&hit.base)),
            Family::Vercel => hint
                .as_deref()
                .and_then(catalog::vercel_provider)
                .map(str::to_string)
                .or_else(|| {
                    literal
                        .and_then(catalog::provider_of_model)
                        .map(str::to_string)
                }),
            _ => literal
                .and_then(catalog::provider_of_model)
                .map(str::to_string),
        };
        found.unwrap_or_else(|| "unknown".into())
    }

    /// The answer's shape, the schema to look up, its name, and the tools.
    fn answer(
        &self,
        hit: &Hit,
        args: &Args<'t>,
        chain: &[Node<'t>],
    ) -> (Answer, Option<SchemaEval>, Option<String>, Option<Tools>) {
        let method = hit.method.as_str();
        let free = Answer {
            shape: AnswerShape::FreeText,
            fields: None,
            labels: None,
            schema: None,
        };
        if method.contains("embed") {
            return (
                Answer {
                    shape: AnswerShape::Embedding,
                    ..free
                },
                None,
                None,
                None,
            );
        }
        // The schema the answer must match, by library.
        let mut schema_node: Option<Node<'t>> = None;
        let mut json_without_schema = false;
        let mut label_hint: Option<u32> = None;
        let mut tools_node: Option<Node<'t>> = None;
        let mut forced: Option<Node<'t>> = None;
        // The AI SDK's `Output.choice`: one label of so many, when they are listed.
        let mut choice: Option<Option<u32>> = None;
        match hit.family {
            Family::OpenAi | Family::LiteLlm => {
                if let Some(rf) = args.any(&["response_format", "text_format"]) {
                    let rf_v = self.through_name(rf);
                    if matches!(rf_v.kind(), "dictionary" | "object") {
                        match self
                            .member(rf_v, "type")
                            .and_then(|t| plain_string(t, self.src))
                            .as_deref()
                        {
                            Some("json_schema") => {
                                schema_node = self
                                    .member(rf_v, "json_schema")
                                    .and_then(|j| self.member(j, "schema"));
                                json_without_schema = schema_node.is_none();
                            }
                            Some("json_object") => json_without_schema = true,
                            _ => {}
                        }
                    } else {
                        schema_node = Some(rf);
                    }
                }
                if let Some(text_opt) = args.get("text") {
                    if let Some(fmt) = self.member(text_opt, "format") {
                        if self
                            .member(fmt, "type")
                            .and_then(|t| plain_string(t, self.src))
                            .as_deref()
                            == Some("json_schema")
                        {
                            schema_node = self.member(fmt, "schema");
                            json_without_schema = schema_node.is_none();
                        }
                    }
                }
                tools_node = args.get("tools");
                if let Some(tc) = args.get("tool_choice") {
                    let s = plain_string(tc, self.src);
                    if s.as_deref() == Some("required")
                        || matches!(self.through_name(tc).kind(), "dictionary" | "object")
                    {
                        forced = Some(tc);
                    }
                }
            }
            Family::Anthropic => {
                if method == "messages.parse" {
                    schema_node = args.get("output_format");
                }
                if let Some(oc) = args.get("output_config") {
                    if let Some(fmt) = self.member(oc, "format") {
                        schema_node = self.member(fmt, "schema");
                        json_without_schema = schema_node.is_none();
                    }
                }
                tools_node = args.get("tools");
                if let Some(tc) = args.get("tool_choice") {
                    let ty = self
                        .member(tc, "type")
                        .and_then(|t| plain_string(t, self.src));
                    if matches!(ty.as_deref(), Some("tool") | Some("any")) {
                        forced = Some(tc);
                    }
                }
            }
            Family::GoogleGenai | Family::GenerativeModel => {
                let config = args.any(&["config", "generation_config", "generationConfig"]);
                if let Some(c) = config {
                    let mime = self
                        .member_any(c, &["response_mime_type", "responseMimeType"])
                        .and_then(|m| plain_string(m, self.src));
                    schema_node = self.member_any(
                        c,
                        &[
                            "response_schema",
                            "responseSchema",
                            "response_json_schema",
                            "responseJsonSchema",
                        ],
                    );
                    match mime.as_deref() {
                        Some("text/x.enum") => label_hint = Some(0),
                        Some("application/json") if schema_node.is_none() => {
                            json_without_schema = true
                        }
                        _ => {}
                    }
                    tools_node = self.member(c, "tools");
                }
                tools_node = tools_node.or_else(|| args.get("tools"));
            }
            Family::Ollama => {
                if let Some(fmt) = args.get("format") {
                    if plain_string(fmt, self.src).as_deref() == Some("json") {
                        json_without_schema = true;
                    } else {
                        schema_node = Some(fmt);
                    }
                }
                tools_node = args.get("tools");
            }
            Family::Bedrock | Family::BedrockCommand => {
                if method.contains("invoke_model") || method.contains("InvokeModel") {
                    return (
                        Answer {
                            shape: AnswerShape::Unknown,
                            ..free
                        },
                        None,
                        None,
                        None,
                    );
                }
                if let Some(tc) = args.get("toolConfig") {
                    tools_node = self.member(tc, "tools");
                    if let Some(choice) = self.member(tc, "toolChoice") {
                        if self.member_any(choice, &["tool", "any"]).is_some() {
                            forced = Some(choice);
                        }
                    }
                }
            }
            Family::LangChain => {
                for c in chain {
                    let p = self.callee_path(*c).unwrap_or_default();
                    let cargs = self.args(*c);
                    if p.ends_with("with_structured_output") || p.ends_with("withStructuredOutput")
                    {
                        schema_node = cargs
                            .positional
                            .first()
                            .copied()
                            .or_else(|| cargs.get("schema"));
                    } else if p.ends_with("bind_tools") || p.ends_with("bindTools") {
                        tools_node = cargs
                            .positional
                            .first()
                            .copied()
                            .or_else(|| cargs.get("tools"));
                        if let Some(tc) = cargs.any(&["tool_choice", "toolChoice"]) {
                            let s = plain_string(tc, self.src);
                            if !matches!(s.as_deref(), Some("auto") | Some("none")) {
                                forced = Some(tc);
                            }
                        }
                    }
                }
            }
            Family::LlamaIndex => {
                if method == "structured_predict" {
                    schema_node = args
                        .positional
                        .first()
                        .copied()
                        .or_else(|| args.get("output_cls"));
                }
            }
            Family::Vercel => {
                if method == "generateObject" || method == "streamObject" {
                    match args
                        .get("output")
                        .and_then(|o| plain_string(o, self.src))
                        .as_deref()
                    {
                        Some("enum") => {
                            let n = args
                                .get("enum")
                                .and_then(|e| self.items(e))
                                .map(|v| v.len() as u32);
                            let shape = Answer {
                                shape: AnswerShape::Label,
                                fields: Some(1),
                                labels: n,
                                schema: None,
                            };
                            return (shape, None, None, None);
                        }
                        Some("no-schema") => json_without_schema = true,
                        _ => schema_node = args.get("schema"),
                    }
                    if schema_node.is_none() {
                        json_without_schema = true;
                    }
                } else {
                    // `Output.object({ schema })`, `Output.array({ element })`, and
                    // `Output.choice({ options })`, a label; `Output.text()` is text.
                    if let Some((kind, oa)) = self.sdk_output(args) {
                        match kind {
                            "choice" => {
                                choice = Some(
                                    oa.get("options")
                                        .and_then(|o| self.items(o))
                                        .map(|v| v.len() as u32),
                                )
                            }
                            "object" | "array" => {
                                schema_node = oa.any(&["schema", "element"]);
                                json_without_schema = schema_node.is_none();
                            }
                            _ => {}
                        }
                    }
                    tools_node = args.get("tools");
                    if let Some(tc) = args.get("toolChoice") {
                        let s = plain_string(tc, self.src);
                        if s.as_deref() == Some("required")
                            || matches!(self.through_name(tc).kind(), "object")
                        {
                            forced = Some(tc);
                        }
                    }
                }
            }
        }

        let tools = tools_node.map(|t| Tools {
            count: self.items(t).map(|v| v.len() as u32),
            forced: forced.is_some(),
        });
        if let Some(labels) = choice {
            let label = Answer {
                shape: AnswerShape::Label,
                fields: Some(1),
                labels,
                schema: None,
            };
            return (label, None, None, tools);
        }

        // A forced tool's input schema is the answer's.
        if forced.is_some() && schema_node.is_none() {
            let list = tools_node.and_then(|t| self.items(t)).unwrap_or_default();
            let wanted = forced
                .and_then(|f| {
                    self.member_any(f, &["name"]).or_else(|| {
                        self.member(f, "function")
                            .and_then(|g| self.member(g, "name"))
                    })
                })
                .and_then(|n| plain_string(n, self.src));
            let chosen = list.iter().copied().find(|t| {
                let name = self
                    .member(*t, "name")
                    .or_else(|| {
                        self.member(*t, "function")
                            .and_then(|f| self.member(f, "name"))
                    })
                    .or_else(|| {
                        self.member(*t, "toolSpec")
                            .and_then(|f| self.member(f, "name"))
                    })
                    .and_then(|n| plain_string(n, self.src));
                wanted.is_none() || name == wanted
            });
            let input = chosen.and_then(|t| {
                self.member(t, "input_schema")
                    .or_else(|| {
                        self.member(t, "function")
                            .and_then(|f| self.member(f, "parameters"))
                    })
                    .or_else(|| {
                        self.member(t, "toolSpec")
                            .and_then(|f| self.member(f, "inputSchema"))
                            .and_then(|s| self.member(s, "json"))
                    })
            });
            if list.len() <= 1 || wanted.is_some() {
                let eval = input.map(|i| self.schema(i)).unwrap_or(SchemaEval::Unknown);
                let (answer, rest, name) = shape_of(eval, None);
                return (answer, rest, name, tools);
            }
        }
        if let Some(s) = schema_node {
            let eval = self.schema(s);
            let (answer, rest, name) = shape_of(eval, label_hint);
            return (answer, rest, name, tools);
        }
        if label_hint.is_some() {
            return (
                Answer {
                    shape: AnswerShape::Label,
                    fields: Some(1),
                    labels: None,
                    schema: None,
                },
                None,
                None,
                tools,
            );
        }
        if json_without_schema {
            return (
                Answer {
                    shape: AnswerShape::Json,
                    ..free
                },
                None,
                None,
                tools,
            );
        }
        if tools.is_some() {
            return (
                Answer {
                    shape: AnswerShape::Tools,
                    ..free
                },
                None,
                None,
                tools,
            );
        }
        if args.spread {
            return (
                Answer {
                    shape: AnswerShape::Unknown,
                    ..free
                },
                None,
                None,
                tools,
            );
        }
        (free, None, None, tools)
    }

    /// The AI SDK's `output: Output.<kind>(...)` of a `generateText` or `streamText` call: its
    /// kind (`object`, `array`, `choice` or `text`) and its arguments. The SDK checks the answer
    /// against an object's, an array's or a choice's schema itself.
    fn sdk_output(&self, args: &Args<'t>) -> Option<(&'static str, Args<'t>)> {
        let o = self.through_name(args.any(&["experimental_output", "output"])?);
        if o.kind() != "call_expression" {
            return None;
        }
        let f = self.t(field(o, "function")?);
        let kind = ["object", "array", "choice", "text"]
            .into_iter()
            .find(|k| f.strip_suffix(k).is_some_and(|r| r.ends_with('.')))?;
        Some((kind, self.args(o)))
    }

    /// Whether the lines that use the answer (`after`, naming one of `names`) hand it to a
    /// function of this file that parses it (`parseReply(text)` doing `JSON.parse`): what that
    /// function makes of it, the scan does not read.
    fn handed_to_parser(&self, after: &str, names: &[String]) -> bool {
        after.lines().any(|l| {
            names.iter().any(|n| mentions(l, n))
                && self.fn_defs.iter().any(|(f, defs)| {
                    calls_named(l, f)
                        && defs.iter().any(|d| {
                            let body = self.t(*d);
                            parses_json(body, py(self.lang)) || string_cut(body, py(self.lang))
                        })
                })
        })
    }

    /// A schema expression: a class, a zod schema, a JSON Schema literal.
    fn schema(&self, n: Node<'t>) -> SchemaEval {
        self.schema_at(n, 0)
    }

    fn schema_at(&self, n: Node<'t>, depth: u32) -> SchemaEval {
        if depth > 6 {
            return SchemaEval::Unknown;
        }
        let n = unwrap(n);
        match n.kind() {
            "identifier" => {
                let name = self.t(n).to_string();
                if let Some(v) = self.single_value(&name) {
                    return match self.schema_at(v, depth + 1) {
                        SchemaEval::Fields { fields, label, .. } => SchemaEval::Fields {
                            fields,
                            label,
                            name: Some(name),
                        },
                        other => other,
                    };
                }
                SchemaEval::Named(name)
            }
            "attribute" | "member_expression" => {
                // `Model.model_json_schema` without the call, or `schemas.Model`.
                let prop = field(n, "attribute").or_else(|| field(n, "property"));
                match prop.map(|p| self.t(p)) {
                    Some(p) if p.starts_with(char::is_uppercase) => {
                        SchemaEval::Named(p.to_string())
                    }
                    _ => SchemaEval::Unknown,
                }
            }
            "call" | "call_expression" => {
                let f = field(n, "function");
                let ftext = f.map(|f| self.t(f)).unwrap_or("");
                let args = self.args(n);
                let last = ftext.rsplit('.').next().unwrap_or(ftext);
                match last {
                    "model_json_schema" | "schema" | "model_json" => {
                        match f.and_then(|f| field(f, "object").or_else(|| field(f, "attribute"))) {
                            Some(obj) => self.schema_at(obj, depth + 1),
                            None => SchemaEval::Unknown,
                        }
                    }
                    "object" if self.is_zod(f) => {
                        let Some(obj) = args.positional.first().map(|o| self.through_name(*o))
                        else {
                            return SchemaEval::Unknown;
                        };
                        let (pairs, _) = self.object_pairs(obj);
                        let label = match pairs.as_slice() {
                            [(_, v)] => self.zod_enum(*v).map(LabelOf::Count),
                            _ => None,
                        };
                        SchemaEval::Fields {
                            fields: pairs.len() as u32,
                            label,
                            name: None,
                        }
                    }
                    "enum" | "nativeEnum" if self.is_zod(f) => match self.zod_enum(n) {
                        Some(k) => SchemaEval::Fields {
                            fields: 1,
                            label: Some(LabelOf::Count(k)),
                            name: None,
                        },
                        None => SchemaEval::Unknown,
                    },
                    "zodResponseFormat"
                    | "zodTextFormat"
                    | "type_to_response_format_param"
                    | "pydantic_function_tool"
                    | "jsonSchema"
                    | "zodSchema" => match args.positional.first() {
                        Some(a) => self.schema_at(*a, depth + 1),
                        None => SchemaEval::Unknown,
                    },
                    // `z.object({...}).describe(...)`, `.strict()`
                    _ => match f.and_then(|f| field(f, "object")) {
                        Some(obj) if matches!(obj.kind(), "call_expression") => {
                            self.schema_at(obj, depth + 1)
                        }
                        _ => SchemaEval::Unknown,
                    },
                }
            }
            "dictionary" | "object" => {
                if let Some(inner) = self.member(n, "schema") {
                    return self.schema_at(inner, depth + 1);
                }
                match self.member(n, "properties") {
                    Some(props) => {
                        let (pairs, _) = self.object_pairs(self.through_name(props));
                        let label = match pairs.as_slice() {
                            [(_, v)] => self
                                .member(*v, "enum")
                                .and_then(|e| self.items(e))
                                .map(|i| LabelOf::Count(i.len() as u32)),
                            _ => None,
                        };
                        SchemaEval::Fields {
                            fields: pairs.len() as u32,
                            label,
                            name: None,
                        }
                    }
                    None => SchemaEval::Unknown,
                }
            }
            _ => SchemaEval::Unknown,
        }
    }

    fn is_zod(&self, f: Option<Node<'t>>) -> bool {
        let Some(f) = f else {
            return false;
        };
        let Some(obj) = field(f, "object") else {
            return false;
        };
        let root = self.t(obj);
        root == "z" || self.imports.get(root).is_some_and(|p| p.starts_with("zod"))
    }

    /// A zod enum's labels: `z.enum([...])` or `z.nativeEnum(E)` (unknown count).
    fn zod_enum(&self, n: Node<'t>) -> Option<u32> {
        let n = unwrap(n);
        if n.kind() != "call_expression" {
            return None;
        }
        let f = field(n, "function")?;
        let last = self.t(f).rsplit('.').next().unwrap_or("");
        if last == "enum" && self.is_zod(Some(f)) {
            let a = self.args(n);
            return a
                .positional
                .first()
                .and_then(|e| self.items(*e))
                .map(|i| i.len() as u32);
        }
        // `z.enum([...]).describe(...)`
        let obj = field(f, "object")?;
        self.zod_enum(obj)
    }

    /// The system prompt's expression, and the expression to read for user text.
    fn system_prompt(
        &self,
        hit: &Hit,
        args: &Args<'t>,
        ctor: &Args<'t>,
        func: (usize, usize),
    ) -> (Option<Node<'t>>, Option<Node<'t>>) {
        let from_messages = |list: Node<'t>| -> Option<Node<'t>> {
            let items = self.items_in(list, func)?;
            for item in items {
                let item = unwrap(item);
                match item.kind() {
                    "dictionary" | "object" => {
                        let role = self
                            .member(item, "role")
                            .and_then(|r| plain_string(r, self.src));
                        if matches!(role.as_deref(), Some("system") | Some("developer")) {
                            let content = self.member(item, "content")?;
                            let content_v = self.through_name(content);
                            if matches!(content_v.kind(), "list" | "array") {
                                return self
                                    .items(content_v)?
                                    .first()
                                    .and_then(|b| self.member(*b, "text"));
                            }
                            return Some(content);
                        }
                    }
                    "tuple" | "array" | "list" => {
                        let parts = kids(item);
                        if parts.len() == 2
                            && plain_string(parts[0], self.src).as_deref() == Some("system")
                        {
                            return Some(parts[1]);
                        }
                    }
                    "call" | "call_expression" | "new_expression" => {
                        let f = field(item, "function").or_else(|| field(item, "constructor"))?;
                        let name = self.t(f);
                        if name.ends_with("SystemMessage") {
                            let a = self.args(item);
                            return a.positional.first().copied().or_else(|| a.get("content"));
                        }
                        if name.ends_with("ChatMessage") {
                            let a = self.args(item);
                            let role = a.get("role").map(|r| self.t(r).to_ascii_lowercase());
                            if role.is_some_and(|r| r.contains("system")) {
                                return a.get("content");
                            }
                        }
                    }
                    _ => {}
                }
            }
            None
        };
        let found = match hit.family {
            Family::OpenAi | Family::LiteLlm | Family::Ollama => args
                .get("instructions")
                .or_else(|| args.any(&["messages", "input"]).and_then(from_messages)),
            Family::Anthropic => args.get("system").map(|s| {
                let v = self.through_name(s);
                if matches!(v.kind(), "list" | "array") {
                    self.items(v)
                        .and_then(|i| i.first().copied())
                        .and_then(|b| self.member(b, "text"))
                        .unwrap_or(s)
                } else {
                    s
                }
            }),
            Family::GoogleGenai => args
                .any(&["config"])
                .and_then(|c| self.member_any(c, &["system_instruction", "systemInstruction"])),
            Family::GenerativeModel => ctor.any(&["system_instruction"]),
            Family::Bedrock | Family::BedrockCommand => args
                .get("system")
                .and_then(|s| self.items(s))
                .and_then(|i| i.first().copied())
                .and_then(|b| self.member(b, "text")),
            Family::LangChain | Family::LlamaIndex => args
                .positional
                .first()
                .copied()
                .or_else(|| args.get("messages"))
                .and_then(from_messages),
            Family::Vercel => args
                .get("system")
                .or_else(|| args.get("messages").and_then(from_messages)),
        };
        let Some(expr) = found else {
            return (None, None);
        };
        (Some(expr), Some(self.in_function(expr, func)))
    }

    /// A list's items, the list given or named (assigned in the function first, then once).
    fn items_in(&self, n: Node<'t>, func: (usize, usize)) -> Option<Vec<Node<'t>>> {
        let v = self.in_function(n, func);
        match v.kind() {
            "list" | "array" | "tuple" => Some(
                kids(v)
                    .into_iter()
                    .filter(|k| k.kind() != "comment")
                    .collect(),
            ),
            _ => self.items(v),
        }
    }

    /// What the identifier `n` was last given inside the function, or `n`.
    fn in_function(&self, n: Node<'t>, func: (usize, usize)) -> Node<'t> {
        let n = unwrap(n);
        if n.kind() != "identifier" {
            return n;
        }
        let Some(values) = self.assigns.get(self.t(n)) else {
            return n;
        };
        let inside: Vec<_> = values
            .iter()
            .filter(|v| {
                v.start_byte() >= func.0
                    && v.end_byte() <= func.1
                    && v.start_byte() < n.start_byte()
            })
            .collect();
        if let Some(last) = inside.last() {
            return unwrap(**last);
        }
        match values.as_slice() {
            [one] => unwrap(*one),
            _ => n,
        }
    }

    fn string_of_in(&self, n: Node<'t>, func: (usize, usize)) -> Option<String> {
        plain_string(self.in_function(n, func), self.src).or_else(|| self.string_of(n))
    }

    /// Whether the system prompt puts a parameter or a request field in by formatting.
    fn user_text_in(&self, n: Node<'t>, params: &[String], _func: (usize, usize)) -> bool {
        let n = unwrap(n);
        let formatted = match n.kind() {
            "string" => kids(n).iter().any(|k| k.kind() == "interpolation"),
            "template_string" => kids(n).iter().any(|k| k.kind() == "template_substitution"),
            "binary_operator" | "binary_expression" => true,
            "call" | "call_expression" => {
                let f = field(n, "function").map(|f| self.t(f)).unwrap_or("");
                f.ends_with(".format")
                    || f.ends_with(".replace")
                    || f.ends_with(".render")
                    || f.ends_with(".substitute")
            }
            "concatenated_string" => kids(n)
                .iter()
                .any(|k| kids(*k).iter().any(|c| c.kind() == "interpolation")),
            _ => false,
        };
        if !formatted {
            return false;
        }
        let mut idents = Vec::new();
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            if matches!(x.kind(), "identifier") {
                idents.push(self.t(x));
            }
            stack.extend(kids(x));
        }
        idents.iter().any(|i| {
            params.iter().any(|p| p == i)
                || matches!(
                    *i,
                    "request"
                        | "req"
                        | "body"
                        | "payload"
                        | "query"
                        | "form"
                        | "user_input"
                        | "input"
                )
        })
    }

    /// The names the call's answer is given (`resp = await …`), and the lines after the call that
    /// use them, in the function.
    fn uses(&self, call: Node<'t>, func: (usize, usize)) -> (Vec<String>, Vec<u32>) {
        let mut names: Vec<String> = Vec::new();
        let mut up = call;
        for _ in 0..4 {
            let Some(p) = up.parent() else { break };
            match p.kind() {
                "await" | "await_expression" | "parenthesized_expression" => up = p,
                "assignment" => {
                    if let Some(l) = field(p, "left") {
                        names.push(self.t(l).to_string());
                    }
                    break;
                }
                "variable_declarator" => {
                    if let Some(l) = field(p, "name") {
                        let t = self.t(l);
                        if l.kind() == "object_pattern" {
                            for k in kids(l) {
                                names.push(self.t(field(k, "value").unwrap_or(k)).to_string());
                            }
                        } else {
                            names.push(t.to_string());
                        }
                    }
                    break;
                }
                "with_item" | "as_pattern" => {
                    if let Some(alias) = field(p, "alias") {
                        names.push(self.t(alias).to_string());
                    }
                    up = p;
                }
                _ => break,
            }
        }
        let text = self.src.get(func.0..func.1).unwrap_or("");
        let start_line = line_of(self.src, func.0);
        let after = end_line(call);
        // One hop: a name given from the answer (`text = resp.choices[0]…`).
        let mut all = names.clone();
        let mut lines = Vec::new();
        for (i, l) in text.lines().enumerate() {
            let at = start_line + i as u32;
            if at <= after {
                continue;
            }
            if all.iter().any(|n| mentions(l, n)) {
                lines.push(at);
                if let Some(derived) = assigned_name(l) {
                    if !all.contains(&derived) {
                        all.push(derived);
                    }
                }
            }
        }
        (all, lines)
    }

    /// The loop feeds tool results or answers back in: it appends to a list the call takes, or
    /// it builds a tool result.
    fn feeds_back(&self, l: Node<'t>, args: &Args<'t>) -> bool {
        let body = self.t(l);
        let mut names: Vec<&str> = Vec::new();
        for (_, v) in &args.named {
            if v.kind() == "identifier" || v.kind() == "shorthand_property_identifier" {
                names.push(self.t(*v));
            }
        }
        for v in &args.positional {
            if v.kind() == "identifier" {
                names.push(self.t(*v));
            }
        }
        let appends = names.iter().any(|n| {
            [".append(", ".push(", ".extend(", " +=", ".concat("]
                .iter()
                .any(|op| body.contains(&format!("{n}{op}")))
        });
        let tool_result = [
            "\"tool_result\"",
            "'tool_result'",
            "\"role\": \"tool\"",
            "'role': 'tool'",
            "role: \"tool\"",
            "role: 'tool'",
            "\"function_call_output\"",
            "ToolMessage(",
        ]
        .iter()
        .any(|p| body.contains(p));
        appends || tool_result
    }

    /// `while True:`, `while (true)`, `for (;;)`.
    fn forever(&self, l: Node<'t>) -> bool {
        match l.kind() {
            "while_statement" => {
                let c = field(l, "condition")
                    .map(|c| self.t(c).trim_matches(['(', ')', ' ']).to_string());
                matches!(c.as_deref(), Some("True") | Some("true") | Some("1"))
            }
            "for_statement" => {
                let t = self.t(l);
                t.starts_with("for (;;)") || t.starts_with("for(;;)")
            }
            _ => false,
        }
    }

    fn finish(&mut self) {
        let per_function = calls_per_function(self.out.sites.iter());
        for s in &mut self.out.sites {
            s.site.facts.calls_in_function = per_function[&s.site.function];
        }
        // zod constants of a JavaScript file are its schemas.
        if !py(self.lang) {
            let mut found = Vec::new();
            for (name, values) in &self.assigns {
                // A class's field is read as `self.x`; `<Class>.x` is the same value again.
                if name.contains('.') && !name.starts_with("self.") {
                    continue;
                }
                if let [v] = values.as_slice() {
                    if let SchemaEval::Fields { fields, label, .. } = self.schema(*v) {
                        let whole = v
                            .parent()
                            .and_then(|d| d.parent())
                            .filter(|p| {
                                matches!(p.kind(), "lexical_declaration" | "variable_declaration")
                            })
                            .unwrap_or(*v);
                        found.push(SchemaDef {
                            name: name.clone(),
                            kind: SchemaKind::Model { fields, label },
                            lines: (line(whole), end_line(whole)),
                        });
                    }
                }
            }
            found.sort_by(|a, b| a.name.cmp(&b.name));
            self.out.schemas.extend(found);
        }
        self.out
            .keys
            .sort_by(|a, b| (a.line, &a.kind).cmp(&(b.line, &b.kind)));
        self.out.keys.dedup();
    }
}

/// Whether a node is a function's own (its `return`s are its own).
fn is_function(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "function_definition"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "function"
            | "lambda"
    )
}

/// What a function returns, in code order: each `return`'s value, not those of the functions
/// inside it; an arrow function's expression body.
fn returns_of(f: Node<'_>) -> Vec<Node<'_>> {
    let Some(body) = field(f, "body") else {
        return Vec::new();
    };
    if f.kind() == "arrow_function" && body.kind() != "statement_block" {
        return vec![body];
    }
    let mut out = Vec::new();
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        if n.kind() == "return_statement" {
            out.extend(kids(n).into_iter().find(|k| k.kind() != "comment"));
            continue;
        }
        if is_function(n) {
            continue;
        }
        stack.extend(kids(n));
    }
    out.sort_by_key(|n| n.start_byte());
    out
}

/// The name of the class a node sits in, the nearest.
fn class_name_of(n: Node<'_>, src: &str) -> Option<String> {
    let mut at = n.parent();
    while let Some(p) = at {
        if CLASS_KINDS.contains(&p.kind()) {
            return field(p, "name").map(|name| text(name, src).to_string());
        }
        at = p.parent();
    }
    None
}

/// The operands of a Python pipe, `a | b | c`, left to right.
fn pipe_operands<'t>(n: Node<'t>, src: &str, out: &mut Vec<Node<'t>>) {
    let n = unwrap(n);
    let pipe =
        n.kind() == "binary_operator" && field(n, "operator").is_some_and(|o| text(o, src) == "|");
    if !pipe || out.len() > 16 {
        out.push(n);
        return;
    }
    for side in [field(n, "left"), field(n, "right")].into_iter().flatten() {
        pipe_operands(side, src, out);
    }
}

/// The class whose own body holds the Python statement of `n` (not one of its methods).
fn class_body_of(n: Node<'_>) -> Option<Node<'_>> {
    let statement = n.parent().filter(|p| p.kind() == "expression_statement")?;
    let block = statement.parent().filter(|p| p.kind() == "block")?;
    block.parent().filter(|p| p.kind() == "class_definition")
}

/// A TypeScript constructor's parameter property: a parameter with `public`, `private`,
/// `protected`, `readonly` or `override` before it, which makes it a field of the class.
fn parameter_property(n: Node<'_>) -> bool {
    let mut cursor = n.walk();
    let found = n.children(&mut cursor).any(|c| {
        matches!(
            c.kind(),
            "accessibility_modifier" | "override_modifier" | "readonly"
        )
    });
    found
}

/// Whether a node sits in a class's body.
fn in_class(n: Node<'_>) -> bool {
    let mut at = n.parent();
    while let Some(p) = at {
        if matches!(
            p.kind(),
            "class_definition" | "class_declaration" | "class_body" | "class"
        ) {
            return true;
        }
        at = p.parent();
    }
    false
}

/// A conditional expression's two values: `X() if c else Y()`, `c ? X() : Y()`.
fn conditional(v: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let v = unwrap(v);
    match v.kind() {
        "conditional_expression" => match kids(v).as_slice() {
            [a, _, b] => Some((*a, *b)),
            _ => None,
        },
        "ternary_expression" => Some((field(v, "consequence")?, field(v, "alternative")?)),
        _ => None,
    }
}

/// Whether a node sits in a branch of an `if`, `elif`, `else`, `switch` or `match`, inside its
/// own function.
fn in_branch(n: Node<'_>) -> bool {
    let mut at = n.parent();
    while let Some(p) = at {
        match p.kind() {
            "if_statement" | "elif_clause" | "else_clause" | "switch_case" | "switch_default"
            | "case_clause" | "match_statement" => return true,
            "function_definition"
            | "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "function"
            | "lambda" => return false,
            _ => {}
        }
        at = p.parent();
    }
    false
}

/// Each function's calls: the distinct calls its sites are read from (a callee bound to two
/// libraries is one call with a site for each).
pub fn calls_per_function<'a>(sites: impl Iterator<Item = &'a SiteOut>) -> HashMap<String, u32> {
    let mut calls: HashMap<String, HashSet<(usize, usize)>> = HashMap::new();
    for s in sites {
        calls
            .entry(s.site.function.clone())
            .or_default()
            .insert((s.call_byte, s.call_end));
    }
    calls
        .into_iter()
        .map(|(f, c)| (f, u32::try_from(c.len()).unwrap_or(u32::MAX)))
        .collect()
}

/// The function a node sits in, by its id; `None` at the top level (a class body counts as the
/// top level).
fn enclosing_fn(n: Node<'_>) -> Option<usize> {
    let mut at = n.parent();
    while let Some(p) = at {
        if matches!(
            p.kind(),
            "function_definition"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "arrow_function"
                | "function_expression"
                | "function"
                | "lambda"
        ) {
            return Some(p.id());
        }
        at = p.parent();
    }
    None
}

/// The names a password's key goes by.
const PASSWORD_WORDS: [&str; 4] = ["password", "passwd", "passphrase", "pwd"];

/// A detector's kind as the scan writes it. A connection-string match that is only a password's
/// assignment (`password="..."`, as the scan writes `password = "..."` for the detectors, or
/// `Pwd=...` alone) is a password; one that names a server or an address stays a connection.
fn kind_read(
    probe: &str,
    start: usize,
    end: usize,
    kind: cledion_redact::Kind,
) -> cledion_redact::Kind {
    use cledion_redact::Kind;
    let found = probe.get(start..end).unwrap_or("");
    if kind == Kind::ConnectionString && password_key_first(found) {
        Kind::Password
    } else {
        kind
    }
}

/// Whether `text` starts with a password's key, then `=` or `:` (quotes and spaces between).
fn password_key_first(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    PASSWORD_WORDS.iter().any(|w| {
        lower.strip_prefix(w).is_some_and(|rest| {
            rest.trim_start_matches(['"', '\'', ' ', '\t'])
                .starts_with(['=', ':'])
        })
    })
}

/// A password match's value: after its key and its `=` or `:` when the match holds the key, with
/// no quotes around it and no closing `;`.
fn password_value(found: &str) -> &str {
    let value = match found.find(['=', ':']) {
        Some(i) if password_key_first(found) => &found[i + 1..],
        _ => found,
    };
    let value = value.trim().trim_end_matches(';').trim();
    for q in ['"', '\''] {
        if let Some(inner) = value.strip_prefix(q).and_then(|v| v.strip_suffix(q)) {
            return inner;
        }
    }
    value
}

/// A format placeholder where a value goes: `%s`, `%(name)s`, `{}`, `{0}`, `{name}`, `?`, `$1`.
fn format_placeholder(v: &str) -> bool {
    if v == "?" {
        return true;
    }
    if let Some(rest) = v.strip_prefix('%') {
        return (1..=24).contains(&rest.len())
            && rest.ends_with(|c: char| c.is_ascii_alphabetic())
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "()_-.+# ".contains(c));
    }
    if let Some(inner) = v.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        return inner.len() <= 40
            && inner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.:!<>[]".contains(c));
    }
    v.strip_prefix('$')
        .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
}

/// A word of a sentence that goes on after `password:`, as in "Wrong password: try again": a
/// value of letters only, then a space and more words.
fn prose_word(v: &str, after: &str) -> bool {
    let word = v.trim_end_matches(['.', ',', '!', '?', ';']);
    !word.is_empty()
        && word.chars().all(|c| c.is_ascii_alphabetic() || c == '\'')
        && after.starts_with(char::is_whitespace)
        && after.trim_start().starts_with(char::is_alphabetic)
}

/// A message rather than a password: words that name the password itself ("The password is too
/// short."), or a sentence of three words or more, capitalised and ended by `.`, `!` or `?`.
fn message(v: &str) -> bool {
    let words: Vec<&str> = v.split_whitespace().collect();
    if words.len() < 2 {
        return false;
    }
    let names_password = words.iter().any(|w| {
        let w = w
            .trim_matches(|c: char| !c.is_ascii_alphabetic())
            .to_ascii_lowercase();
        PASSWORD_WORDS.iter().any(|p| w.starts_with(p))
    });
    let sentence = words.len() >= 3
        && v.starts_with(|c: char| c.is_uppercase())
        && v.trim_end().ends_with(['.', '!', '?']);
    names_password || sentence
}

/// A name rather than a password: letters, `_`, `-` and `.` only, two words or more, every word
/// of it a word of the name it is given to (`WRONG_PASSWORD = "wrong_password"`) or a
/// password's among them (`password_required`). One word is a password, even one of the name's
/// own (`POSTGRES_PASSWORD = "postgres"`, a service's default).
fn names_a_status(v: &str, context: Option<&str>) -> bool {
    if v.is_empty()
        || !v
            .chars()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '-' | '.'))
    {
        return false;
    }
    let words = name_words(v);
    let in_name = context.is_some_and(|name| {
        let of_name = name_words(name);
        words.len() >= 2 && words.iter().all(|w| of_name.contains(w))
    });
    let with_password =
        words.len() >= 2 && words.iter().any(|w| PASSWORD_WORDS.contains(&w.as_str()));
    in_name || with_password
}

/// A name's words, lowercased: cut at anything but a letter or a digit, and where a lowercase
/// letter or a digit meets an uppercase one (`wrongPassword`).
fn name_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut after_lower = false;
    for c in s.chars() {
        if !c.is_ascii_alphanumeric() {
            if !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
            after_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && after_lower && !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        after_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        word.push(c.to_ascii_lowercase());
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// A detector match that is not a key: a placeholder a person is meant to replace; a token or
/// API key with no key-like run in it (`Authorization: Bearer ` once its substitution is gone,
/// `API_KEY: Must be valid`); a password that is a format placeholder (`password: %s`), a word
/// of a sentence (`Wrong password: try again`), a message or the name of a status; or, for a
/// card number, digits inside longer numbers (an SVG path's `143.457C77.2953 143.443`).
fn not_a_key(
    probe: &str,
    start: usize,
    end: usize,
    kind: cledion_redact::Kind,
    context: Option<&str>,
) -> bool {
    use cledion_redact::Kind;
    let found = probe.get(start..end).unwrap_or("");
    let lower = found.to_ascii_lowercase();
    const PLACEHOLDERS: [&str; 8] = [
        "your",
        "example",
        "xxxx",
        "placeholder",
        "changeme",
        "<",
        "...",
        "1234567890",
    ];
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    match kind {
        Kind::Token | Kind::ApiKey => !has_key_run(found),
        Kind::Password => {
            let value = password_value(found);
            let after = probe.get(end..).unwrap_or("");
            format_placeholder(value)
                || prose_word(value, after)
                || message(value)
                || names_a_status(value, context)
        }
        Kind::Card => {
            if matches!(
                context,
                Some("d" | "points" | "viewBox" | "transform" | "path")
            ) {
                return true;
            }
            let before = probe.get(..start).and_then(|s| s.chars().next_back());
            let after = probe.get(end..).and_then(|s| s.chars().next());
            found.contains('.')
                || [before, after]
                    .into_iter()
                    .flatten()
                    .any(|c| c == '.' || c.is_ascii_alphanumeric())
        }
        _ => false,
    }
}

/// A run of twelve or more key characters with both letters and digits in it.
fn has_key_run(s: &str) -> bool {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || "-_+/=".contains(c)))
        .any(|w| {
            w.len() >= 12
                && w.chars().any(|c| c.is_ascii_digit())
                && w.chars().any(|c| c.is_ascii_alphabetic())
        })
}

/// The 1-based line of a byte offset.
fn line_of(src: &str, byte: usize) -> u32 {
    1 + src.get(..byte).map_or(0, |s| s.matches('\n').count()) as u32
}

fn contains(outer: Node<'_>, inner: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// Whether `line` names `name` as a whole word.
pub fn mentions(line: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    line.match_indices(name).any(|(i, _)| {
        let before = line[..i].chars().next_back();
        let after = line[i + name.len()..].chars().next();
        !before.is_some_and(word) && !after.is_some_and(word)
    })
}

/// The name a line assigns, if it is a simple assignment (`x = …`, `const x = …`).
fn assigned_name(line: &str) -> Option<String> {
    let t = line.trim_start();
    let t = t
        .strip_prefix("const ")
        .or_else(|| t.strip_prefix("let "))
        .or_else(|| t.strip_prefix("var "))
        .unwrap_or(t);
    let (left, right) = t.split_once('=')?;
    if right.starts_with('=') || left.ends_with(['!', '<', '>', '=']) {
        return None;
    }
    let left = left.trim();
    let left = left.split(':').next().unwrap_or(left).trim();
    (!left.is_empty() && left.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .then(|| left.to_string())
}

/// String methods or regular expressions that cut fields out of the answer's text. Searching it
/// (`find`, `index`, `in`) or replacing in it is no parsing.
fn string_cut(text: &str, python: bool) -> bool {
    let ops: &[&str] = if python {
        &[
            ".split(",
            ".partition(",
            ".rpartition(",
            ".startswith(",
            ".endswith(",
            ".splitlines(",
            "re.search(",
            "re.match(",
            "re.findall(",
            "re.fullmatch(",
        ]
    } else {
        &[
            ".split(",
            ".match(",
            ".matchAll(",
            ".startsWith(",
            ".endsWith(",
            ".substring(",
            "RegExp(",
            ".exec(",
        ]
    };
    ops.iter().any(|op| text.contains(op))
}

/// JSON read from text.
fn parses_json(text: &str, python: bool) -> bool {
    if python {
        ["json.loads(", "json.load(", "orjson.loads("]
            .iter()
            .any(|p| text.contains(p))
    } else {
        text.contains("JSON.parse(")
    }
}

/// Whether `line` calls the function `name`: `name(`, not after a name's character or a `.`.
fn calls_named(line: &str, name: &str) -> bool {
    let call = format!("{name}(");
    line.match_indices(&call).any(|(i, _)| {
        line[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.')))
    })
}

/// The answer goes through a schema in the function.
fn validates(text: &str, python: bool) -> bool {
    if python {
        [
            "model_validate",
            "parse_obj(",
            "parse_raw(",
            "TypeAdapter(",
            "validate_json(",
            "jsonschema.validate(",
            "validate(instance",
        ]
        .iter()
        .any(|p| text.contains(p))
    } else {
        text.contains(".safeParse(")
            || text
                .match_indices(".parse(")
                .any(|(i, _)| !text[..i].ends_with("JSON") && !text[..i].ends_with("Date"))
    }
}

/// An image part is built.
fn images_in(text: &str) -> bool {
    [
        "\"image_url\"",
        "'image_url'",
        "image_url:",
        "\"input_image\"",
        "'input_image'",
        "\"type\": \"image\"",
        "'type': 'image'",
        "type: \"image\"",
        "type: 'image'",
        "from_image(",
        "mime_type=\"image/",
        "mime_type='image/",
        "mimeType: \"image/",
        "mimeType: 'image/",
        "\"media_type\": \"image/",
        "'media_type': 'image/",
        "media_type: \"image/",
        "\"image/png\"",
        "\"image/jpeg\"",
        "'image/png'",
        "'image/jpeg'",
    ]
    .iter()
    .any(|p| text.contains(p))
}

/// The ids a JavaScript SDK method takes before its body, by the method: the Assistants runs
/// (`beta.threads.runs.*`) take the thread's id first (the run's, for `submitToolOutputs` in
/// openai-node 5); `submitToolOutputs` in openai-node 4 takes both, which its four arguments
/// (two ids, the body, the options) tell. Every other method takes its body first.
fn leading_ids(method: &str, args: usize) -> usize {
    let Some(name) = method.strip_prefix("beta.threads.runs.") else {
        return 0;
    };
    if name.starts_with("submitToolOutputs") && args >= 4 {
        2
    } else {
        1
    }
}

/// Prompt template files the function names by a literal path.
fn template_paths(text: &str) -> Vec<String> {
    const EXT: [&str; 9] = [
        ".txt",
        ".md",
        ".prompt",
        ".j2",
        ".jinja",
        ".jinja2",
        ".tmpl",
        ".mustache",
        ".hbs",
    ];
    let mut out = Vec::new();
    for quote in ['"', '\'', '`'] {
        let mut parts = text.split(quote);
        parts.next();
        while let Some(inside) = parts.next() {
            if inside.len() < 200
                && !inside.contains(['\n', ' ', '{', '$'])
                && EXT.iter().any(|e| inside.to_ascii_lowercase().ends_with(e))
                && !out.contains(&inside.to_string())
            {
                out.push(inside.to_string());
            }
            parts.next();
        }
    }
    out.sort();
    out
}

/// A `@retry` decorator with no `stop`.
fn unbounded_decorator(decorators: &str) -> bool {
    decorators.lines().any(|d| {
        let d = d.trim();
        (d.starts_with("@retry")
            || d.starts_with("@tenacity.retry")
            || d.starts_with("@backoff.on_exception"))
            && !d.contains("stop")
            && !d.contains("max_tries")
            && !d.contains("max_time")
    })
}

fn has_main_guard(src: &str) -> bool {
    src.lines().any(|l| {
        let l = l.trim();
        l.starts_with("if __name__") && (l.contains("\"__main__\"") || l.contains("'__main__'"))
    })
}

/// The one class a parameter's type names, as written: `Assistant`, `"Assistant"`,
/// `Optional[Assistant]`, `Assistant | None`, `: Assistant | undefined`, `module.Assistant`.
/// `None` for anything else (a union of two classes, a generic, a type with no name).
pub(crate) fn class_of_annotation(ty: &str) -> Option<String> {
    let t = ty.trim().trim_start_matches(':').trim();
    let t = t.trim_matches(['"', '\'']);
    let t = t
        .strip_prefix("Optional[")
        .or_else(|| t.strip_prefix("typing.Optional["))
        .and_then(|r| r.strip_suffix(']'))
        .unwrap_or(t);
    let parts: Vec<&str> = t
        .split('|')
        .map(|p| p.trim().trim_matches(['"', '\'']))
        .filter(|p| !matches!(*p, "None" | "null" | "undefined"))
        .collect();
    let [one] = parts.as_slice() else {
        return None;
    };
    let named = one
        .split('.')
        .all(|w| !w.is_empty() && w.chars().all(|c| c.is_alphanumeric() || c == '_'));
    named.then(|| one.to_string())
}

/// `Literal["a", "b"]`: how many labels; an enum's name, looked up later.
fn label_of_annotation(ty: &str) -> Option<LabelOf> {
    let t = ty.trim();
    let inner = t
        .strip_prefix("Literal[")
        .or_else(|| t.strip_prefix("typing.Literal["))
        .and_then(|r| r.strip_suffix(']'));
    if let Some(inner) = inner {
        let mut depth = 0i32;
        let mut count = 1u32;
        let mut in_str: Option<char> = None;
        for c in inner.chars() {
            match (in_str, c) {
                (Some(q), c) if c == q => in_str = None,
                (Some(_), _) => {}
                (None, '"' | '\'') => in_str = Some(c),
                (None, '[' | '(') => depth += 1,
                (None, ']' | ')') => depth -= 1,
                (None, ',') if depth == 0 => count += 1,
                _ => {}
            }
        }
        if inner.trim_end().ends_with(',') {
            count -= 1;
        }
        return Some(LabelOf::Count(count));
    }
    if !t.is_empty()
        && t.chars().all(|c| c.is_alphanumeric() || c == '_')
        && t.starts_with(char::is_uppercase)
    {
        return Some(LabelOf::Enum(t.to_string()));
    }
    None
}

/// The answer's record from a schema found at the call.
fn shape_of(
    eval: SchemaEval,
    label_hint: Option<u32>,
) -> (Answer, Option<SchemaEval>, Option<String>) {
    match eval {
        SchemaEval::Fields {
            fields,
            label,
            name,
        } => {
            let answer = match (&label, fields) {
                (Some(LabelOf::Count(k)), 1) => Answer {
                    shape: AnswerShape::Label,
                    fields: Some(1),
                    labels: Some(*k),
                    schema: name.clone(),
                },
                (Some(LabelOf::Enum(_)), 1) => Answer {
                    shape: AnswerShape::Label,
                    fields: Some(1),
                    labels: None,
                    schema: name.clone(),
                },
                _ => Answer {
                    shape: AnswerShape::Json,
                    fields: Some(fields),
                    labels: None,
                    schema: name.clone(),
                },
            };
            let pending = match label {
                Some(LabelOf::Enum(e)) if fields == 1 => {
                    Some(SchemaEval::Named(format!("enum:{e}")))
                }
                _ => None,
            };
            (answer, pending, name)
        }
        SchemaEval::Named(name) => {
            let shape = if label_hint.is_some() {
                AnswerShape::Label
            } else {
                AnswerShape::Json
            };
            (
                Answer {
                    shape,
                    fields: None,
                    labels: None,
                    schema: Some(name.clone()),
                },
                Some(SchemaEval::Named(name.clone())),
                Some(name),
            )
        }
        SchemaEval::Unknown => (
            Answer {
                shape: if label_hint.is_some() {
                    AnswerShape::Label
                } else {
                    AnswerShape::Json
                },
                fields: None,
                labels: None,
                schema: None,
            },
            None,
            None,
        ),
    }
}

/// A model literal, kept only when it has a model id's shape.
fn literal_model(s: &str) -> ModelRef {
    if model_id_shaped(s) {
        ModelRef::Literal(s.to_string())
    } else {
        ModelRef::Unknown
    }
}

/// The package part of a resolved path: `@ai-sdk/openai.openai` → `@ai-sdk/openai`.
fn package_of(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix('@') {
        let end = rest
            .find('/')
            .and_then(|slash| rest[slash..].find('.').map(|d| slash + d))
            .map_or(path.len(), |i| i + 1);
        return &path[..end];
    }
    path.split('.').next().unwrap_or(path)
}

/// A detector's kind as the record writes it.
pub fn secret_kind(kind: cledion_redact::Kind) -> &'static str {
    use cledion_redact::Kind;
    match kind {
        Kind::Card => "card",
        Kind::Iban => "iban",
        Kind::Token => "token",
        Kind::ApiKey => "api_key",
        Kind::ConnectionString => "connection",
        Kind::PrivateKey => "private_key",
        Kind::Password => "password",
        Kind::Email => "email",
        Kind::Phone => "phone",
        Kind::Unsure => "unsure",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_ids_have_a_shape() {
        assert!(model_id_shaped("gpt-x-mini"));
        assert!(model_id_shaped("anthropic.claude-x-v1:0"));
        assert!(model_id_shaped("org/model_7b"));
        assert!(!model_id_shaped("a b"));
        assert!(!model_id_shaped(""));
        assert!(!model_id_shaped(&"a".repeat(101)));
    }

    #[test]
    fn literal_annotations_count_their_labels() {
        assert_eq!(
            label_of_annotation("Literal['a', 'b', 'c']"),
            Some(LabelOf::Count(3))
        );
        assert_eq!(
            label_of_annotation("Literal[\"a,b\", 'c']"),
            Some(LabelOf::Count(2))
        );
        assert_eq!(
            label_of_annotation("Priority"),
            Some(LabelOf::Enum("Priority".into()))
        );
        assert_eq!(label_of_annotation("str"), None);
    }

    #[test]
    fn packages_of_paths() {
        assert_eq!(package_of("@ai-sdk/openai.openai"), "@ai-sdk/openai");
        assert_eq!(package_of("@ai-sdk/openai.openai.chat"), "@ai-sdk/openai");
        assert_eq!(
            package_of("ollama-ai-provider.ollama"),
            "ollama-ai-provider"
        );
    }

    #[test]
    fn a_name_is_mentioned_as_a_word() {
        assert!(mentions("x = resp.text", "resp"));
        assert!(!mentions("x = response", "resp"));
        assert_eq!(
            assigned_name("    text = resp.choices[0]"),
            Some("text".into())
        );
        assert_eq!(
            assigned_name("const out = JSON.parse(x)"),
            Some("out".into())
        );
        assert_eq!(assigned_name("if a == b:"), None);
    }

    fn read(lang: Lang, src: &str) -> FileOut {
        let mut p = crate::syntax::Parsers::new().unwrap();
        let tree = p
            .parse(lang, src, std::time::Duration::from_secs(5))
            .unwrap();
        Analyzer::new(lang, src, "x", &tree).run()
    }

    #[test]
    fn prose_placeholders_names_and_substitutions_are_not_keys() {
        let key = format!("sk-{}", ["Qm", "7v", "Lx", "2p"].concat().repeat(6));
        let py = format!(
            "\"\"\"Set API_KEY='{key}' first.\"\"\"\n\
             H = {{\"api_key\": 1}}\n\
             def f(token):\n    \
                 h = {{\"authorization\": f\"Bearer {{token}}\"}}\n    \
                 print(\"export ANTHROPIC_API_KEY='your-api-key-here'\")\n    \
                 print(\"  ANTHROPIC_API_KEY: Must be a valid API key\")\n\
             API_KEY = \"{key}\"\n"
        );
        let out = read(Lang::Python, &py);
        let lines: Vec<u32> = out.keys.iter().map(|k| k.line).collect();
        assert_eq!(lines, [7], "{:?}", out.keys);
        let tsx = "export const A = (t: string) => <path d=\"M72.7643 143.457C77.2953 143.443 79.508 148.98 76.2146 152.092L42.7738 183.69C39.5361 186.749 34.2157 184.366 34.3419 179.914\" title={`Bearer ${t}`} />;\n\
                   const h = (t: string) => ({ authorization: `Bearer ${t}` });\n";
        assert!(read(Lang::Tsx, tsx).keys.is_empty());
    }

    #[test]
    fn a_client_passed_in_or_made_on_the_spot_is_followed() {
        let py = "import anthropic\n\
                  from anthropic import Anthropic\n\
                  \n\
                  class A:\n    \
                      def __init__(self, client=None):\n        \
                          self.client = client or Anthropic()\n\
                  \n    \
                      def run(self, t):\n        \
                          return self.client.beta.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])\n\
                  \n\
                  def g(client, t):\n    \
                      return client.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])\n";
        let out = read(Lang::Python, py);
        let got: Vec<(&str, &str, u32)> = out
            .sites
            .iter()
            .map(|s| {
                (
                    s.site.method.as_str(),
                    s.site.provider.as_str(),
                    s.site.line,
                )
            })
            .collect();
        // A parameter with no type is no client the scan can tell (line 12): its file's import
        // stays a lead.
        assert_eq!(got, [("beta.messages.create", "anthropic", 9)]);
        // With no client library imported, a parameter's call is no model call.
        let plain =
            "def g(client, t):\n    return client.messages.create(model=\"m\", messages=[])\n";
        assert!(read(Lang::Python, plain).sites.is_empty());
    }

    #[test]
    fn template_files_are_found_by_their_extension() {
        let t = "p = open('prompts/triage.txt').read()\nq = Path(\"x.md\")\n";
        assert_eq!(template_paths(t), ["prompts/triage.txt", "x.md"]);
    }
}
