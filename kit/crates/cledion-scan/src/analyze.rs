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

/// Deeper than this, a tree is not walked further (a generated file of nested expressions).
const MAX_DEPTH: u32 = 1500;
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
}

/// An import of an AI library: a lead, with its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeadOut {
    pub line: u32,
    pub library: &'static str,
    pub priced: bool,
    pub kind: LeadKind,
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
    /// The `--add` entries that matched a call, by index, and who found the call.
    pub pointed: Vec<(usize, FoundBy)>,
    /// The same entries, by index, with the line their call starts on as written, trimmed at
    /// both ends: the checks compare it with the entry's `text`.
    pub pointed_lines: Vec<(usize, String)>,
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
    /// `**kwargs` or `...options`: more may be passed than the scan sees.
    spread: bool,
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
    pub func_lines: (u32, u32),
    /// Lines after the call that use what it returns.
    pub use_lines: Vec<u32>,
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
    /// Name (`client`, `self.client`) → the values assigned to it, anywhere in the file.
    assigns: HashMap<String, Vec<Node<'t>>>,
    out: FileOut,
    /// Calls already taken as sites (a method chain is visited once per node).
    seen: HashSet<usize>,
    /// This file's `--add` entries, by their index in the file given, for the first pass.
    pointed: &'t [(usize, PointedCall)],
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
            out: FileOut::default(),
            seen: HashSet::new(),
            pointed: &[],
        }
    }

    /// The `--add` entries for this file, for the first pass (`run`).
    pub fn with_pointed(mut self, pointed: &'t [(usize, PointedCall)]) -> Analyzer<'t> {
        self.pointed = pointed;
        self
    }

    /// The second pass: the calls to functions named in `names`, resolved by name and import.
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
                self.target_of_object(obj, name, class_here)
            }
            _ => None,
        };
        let Some(target) = target else {
            return;
        };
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
            TargetRef::Module { .. } => false,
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
            func_lines,
            use_lines,
        });
    }

    fn target_of_object(
        &self,
        obj: Node<'t>,
        name: String,
        class_here: Option<String>,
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
            // `svc = Service()`, then `svc.run()`.
            let v = self.single_value(o).map(unwrap)?;
            if !matches!(v.kind(), "call" | "call_expression" | "new_expression") {
                return None;
            }
            let ctor = unwrap(field(v, "function").or_else(|| field(v, "constructor"))?);
            if ctor.kind() != "identifier" {
                return None;
            }
            let c = self.t(ctor);
            if self.local_classes.contains(c) {
                return Some(TargetRef::Local {
                    class: Some(c.to_string()),
                    name,
                });
            }
            return match self.import_src.get(c) {
                Some((m, Some(member))) => Some(TargetRef::Module {
                    module: m.clone(),
                    class: Some(member.clone()),
                    name,
                }),
                _ => None,
            };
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

    fn t(&self, n: Node<'_>) -> &'t str {
        text(n, self.src)
    }

    /// Reads the file: the first pass gathers imports, assignments and schemas; the second
    /// walks scopes and finds the calls.
    pub fn run(mut self) -> FileOut {
        let root = self.tree.root_node();
        self.gather(root);
        self.out.main_guard = py(self.lang) && has_main_guard(self.src);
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
        self.finish();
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
            match n.kind() {
                "import_statement" if py(self.lang) => self.py_import(n),
                "import_from_statement" if py(self.lang) => self.py_from_import(n),
                "import_statement" => self.js_import(n),
                "assignment" if py(self.lang) => {
                    if let (Some(l), Some(r)) = (field(n, "left"), field(n, "right")) {
                        self.assign(l, r);
                    }
                }
                "variable_declarator" => {
                    if let (Some(l), Some(r)) = (field(n, "name"), field(n, "value")) {
                        self.js_declarator(l, r);
                    }
                }
                "assignment_expression" => {
                    if let (Some(l), Some(r)) = (field(n, "left"), field(n, "right")) {
                        self.assign(l, r);
                    }
                }
                "public_field_definition" | "field_definition" => {
                    let name = field(n, "name").or_else(|| field(n, "property"));
                    if let (Some(l), Some(r)) = (name, field(n, "value")) {
                        let key = format!("self.{}", self.t(l));
                        self.assigns.entry(key).or_default().push(r);
                    }
                }
                "class_definition" if py(self.lang) => self.py_schema(n),
                _ => {}
            }
            for k in kids(n).into_iter().rev() {
                stack.push((k, depth + 1));
            }
        }
    }

    /// A lead when `module` is an AI library's, at `at`'s line: boto3 only in a file that names
    /// Bedrock.
    fn lead(&mut self, module: &str, at: Node<'t>) {
        let Some((library, priced)) = catalog::lead_library(self.lang, module) else {
            return;
        };
        if library == "boto3" && !self.src.contains("bedrock") {
            return;
        }
        self.out.leads.push(LeadOut {
            line: line(at),
            library,
            priced,
            kind: LeadKind::Import,
        });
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
                self.res_name(&name, depth, visiting, n)
            }
            "attribute" | "member_expression" => {
                let obj = field(n, "object")?;
                let prop = field(n, "attribute").or_else(|| field(n, "property"))?;
                let prop = self.t(prop);
                if obj.kind() == "this" || matches!(self.t(obj), "self" | "cls") {
                    return self.res_name(&format!("self.{prop}"), depth, visiting, n);
                }
                let base = self.res(obj, depth + 1, visiting)?;
                Some(Res {
                    path: format!("{}.{prop}", base.path),
                    ..base
                })
            }
            "call" | "call_expression" | "new_expression" => {
                let f = field(n, "function").or_else(|| field(n, "constructor"))?;
                let base = self.res(f, depth + 1, visiting)?;
                if base.path.starts_with("boto3") && base.path.ends_with(".client") {
                    let args = self.args(n);
                    let service = args
                        .positional
                        .first()
                        .copied()
                        .or_else(|| args.get("service_name"))
                        .and_then(|a| plain_string(a, self.src));
                    if service.as_deref() == Some("bedrock-runtime") {
                        return Some(Res {
                            path: "bedrock-runtime()".into(),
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

    /// What a name resolves to where it is used: a value given in the same function before the
    /// use first (the nearest), then one given at the top level, then any.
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
        let values = self.assigns.get(name)?;
        let here = enclosing_fn(at);
        let mut ordered: Vec<Node<'t>> = values
            .iter()
            .copied()
            .filter(|v| {
                here.is_some() && enclosing_fn(*v) == here && v.start_byte() < at.start_byte()
            })
            .rev()
            .collect();
        ordered.extend(
            values
                .iter()
                .copied()
                .filter(|v| enclosing_fn(*v).is_none()),
        );
        ordered.extend(values.iter().copied());
        visiting.push(name.to_string());
        let found = ordered
            .into_iter()
            .find_map(|v| self.res(v, depth + 1, visiting));
        visiting.pop();
        found
    }

    fn resolve(&self, n: Node<'t>) -> Option<Res<'t>> {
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
                "dictionary_splat" | "list_splat" | "spread_element" => out.spread = true,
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
                }
            }
        }
        out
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
        if depth > MAX_DEPTH {
            return;
        }
        let kind = n.kind();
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
            .map(|k| self.t(k).trim_matches(['"', '\'']).to_string());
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
        for span in cledion_redact::find_secrets(&probe) {
            if not_a_key(&probe, span.start, span.end, span.kind, context.as_deref()) {
                continue;
            }
            let offset = match &context {
                Some(name) => span.start.saturating_sub(name.len() + 2),
                None => span.start,
            };
            let before = body.get(..offset.min(body.len())).unwrap_or("");
            let l = line(n) + before.matches('\n').count() as u32;
            let kind = secret_kind(span.kind).to_string();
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
        let hit = match self.callee_path(n).or_else(|| self.imported_client(n)) {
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
        if let Some(i) = pointed {
            let text = self.line_text(n);
            for j in self.twins(i) {
                self.out.pointed_lines.push((j, text.to_string()));
            }
        }
        match (hit, pointed) {
            // The catalog knows the call: an entry pointing at it is matched by the scan.
            (Some(hit), _) => {
                self.seen.insert(n.id());
                let f = field(n, "function").or_else(|| field(n, "constructor"));
                let res = f.and_then(|f| self.resolve(f));
                let site = self.site(n, &hit, res.as_ref(), scopes);
                self.out.sites.push(site);
                if let Some(i) = pointed {
                    self.scan_matched(i, hit.family);
                }
            }
            (None, Some(i)) => self.pointed_site(n, i, scopes),
            (None, None) => {}
        }
    }

    fn web_app_check(&mut self, _n: Node<'t>) {}

    /// The `--add` entry pointing at this call: on the line it starts on, with its callee as
    /// written, whitespace removed. Only the first matching call on a line counts, for each entry.
    /// Entries with the same line and callee point at the same call: the first is returned, and
    /// the others are matched with it. The checks then compare the line with each entry's text.
    fn pointed_at(&self, call: Node<'t>) -> Option<usize> {
        if self.pointed.is_empty() {
            return None;
        }
        let f = field(call, "function").or_else(|| field(call, "constructor"))?;
        let callee = callee_key(self.t(f));
        let at = line(call);
        let matched = |p: &PointedCall| {
            self.out.pointed.iter().any(|(m, _)| {
                self.pointed
                    .iter()
                    .any(|(j, q)| j == m && q.line == p.line && q.call == p.call)
            })
        };
        self.pointed
            .iter()
            .find(|(_, p)| p.line == at && p.call == callee && !matched(p))
            .map(|(i, _)| *i)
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

    /// The `--add` entry `index` and the entries with its line and callee, in the file's order.
    fn twins(&self, index: usize) -> Vec<usize> {
        let Some((_, p)) = self.pointed.iter().find(|(i, _)| *i == index) else {
            return Vec::new();
        };
        self.pointed
            .iter()
            .filter(|(_, q)| q.line == p.line && q.call == p.call)
            .map(|(i, _)| *i)
            .collect()
    }

    /// The catalog knows the call `--add` entry `index` points at: it and its twins are matched
    /// by the scan, with the family the catalog read the call as.
    fn scan_matched(&mut self, index: usize, family: Family) {
        for i in self.twins(index) {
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
        for i in self.twins(index) {
            let Some((_, p)) = pointed.iter().find(|(j, _)| *j == i) else {
                continue;
            };
            // The provider the catalog gives the library; where it fixes none, the site works it
            // out from the model, as for a call the catalog knows.
            let hit = Hit {
                family: p.family,
                library: p.library,
                provider: p.provider,
                method: p.method.clone(),
                class: String::new(),
                base: String::new(),
            };
            let mut site = self.site(call, &hit, res.as_ref(), scopes);
            site.site.found_by = FoundBy::Agent;
            site.from_addition = Some(i);
            self.out.sites.push(site);
            self.out.pointed.push((i, FoundBy::Agent));
        }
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

    /// A call on an object the scan cannot follow, read by the client library the file imports
    /// and the method it ends in (see `catalog::imported_client`).
    fn imported_client(&self, call: Node<'t>) -> Option<String> {
        let f = field(call, "function")?;
        if !matches!(f.kind(), "attribute" | "member_expression") {
            return None;
        }
        let chain: String = self.t(f).chars().filter(|c| !c.is_whitespace()).collect();
        let imported = |module: &str| {
            self.imports.values().any(|p| {
                p == module
                    || p.strip_prefix(module)
                        .is_some_and(|rest| rest.starts_with('.'))
            })
        };
        catalog::imported_client(self.lang, &chain, &imported)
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

        let (model_node, provider_hint) = self.model_node(hit, &args, &ctor_args);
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
        let provider = self.provider(hit, &model, provider_hint, &ctor_args);

        let stream = hit.method.to_ascii_lowercase().contains("stream")
            || args
                .get("stream")
                .is_some_and(|v| matches!(self.t(v), "True" | "true"));

        let (answer, schema, schema_name, tools) = self.answer(hit, &args, &chain);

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
        let timeout_node = args
            .any(&["timeout", "request_timeout", "abortSignal", "signal"])
            .or_else(|| ctor_args.any(&["timeout", "request_timeout", "config", "timeoutMs"]));
        let timeout = timeout_node.and_then(|v| number(v, self.src));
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
        }) || validates(func_text, py(self.lang));

        let in_loop = scope.is_some_and(|s| s.loops.iter().any(|l| self.feeds_back(*l, &args)));
        let retries_unbounded = scope.is_some_and(|s| {
            let forever = s.loops.iter().any(|l| self.forever(*l));
            let tried = s
                .tries
                .iter()
                .any(|t| s.loops.iter().any(|l| contains(*l, *t)));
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
            timeout_set: timeout_node.is_some(),
            retries,
            retries_unbounded,
            user_text_in_system,
        };
        let model_line = model_node.filter(|_| model_literal.is_some()).map(line);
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
        }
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
            Family::OpenAi
            | Family::Anthropic
            | Family::LiteLlm
            | Family::Ollama
            | Family::GoogleGenai => (args.get("model"), None),
            Family::Bedrock | Family::BedrockCommand => (args.any(&["modelId", "model_id"]), None),
            Family::GenerativeModel => (
                ctor.positional
                    .first()
                    .copied()
                    .or_else(|| ctor.any(&["model_name", "model"])),
                None,
            ),
            Family::LangChain => {
                if hit.class == "init_chat_model" {
                    let hint = ctor
                        .get("model_provider")
                        .and_then(|p| plain_string(p, self.src));
                    (
                        ctor.positional
                            .first()
                            .copied()
                            .or_else(|| ctor.get("model")),
                        hint,
                    )
                } else {
                    (
                        ctor.any(&["model", "model_name", "model_id", "modelName", "modelId"]),
                        None,
                    )
                }
            }
            Family::LlamaIndex => (ctor.any(&["model", "model_name"]), None),
            Family::Vercel => {
                let Some(m) = args.get("model") else {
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
                let literal = plain_string(v, self.src).filter(|s| model_id_shaped(s));
                return ModelRef::Constant { name, literal };
            }
            if self.assigns.contains_key(&name) {
                return ModelRef::Constant {
                    name,
                    literal: None,
                };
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

    fn provider(
        &self,
        hit: &Hit,
        model: &ModelRef,
        hint: Option<String>,
        _ctor: &Args<'t>,
    ) -> String {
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
                    if let Some(o) = args.any(&["experimental_output", "output"]) {
                        // `Output.object({ schema })`
                        let o = self.through_name(o);
                        if o.kind() == "call_expression" {
                            let oa = self.args(o);
                            schema_node = oa.get("schema");
                            json_without_schema = schema_node.is_none();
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
        let mut per_function: HashMap<String, u32> = HashMap::new();
        for s in &self.out.sites {
            *per_function.entry(s.site.function.clone()).or_insert(0) += 1;
        }
        for s in &mut self.out.sites {
            s.site.facts.calls_in_function = per_function[&s.site.function];
        }
        // zod constants of a JavaScript file are its schemas.
        if !py(self.lang) {
            let mut found = Vec::new();
            for (name, values) in &self.assigns {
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

/// A detector match that is not a key: a placeholder a person is meant to replace; a token or
/// API key with no key-like run in it (`Authorization: Bearer ` once its substitution is gone,
/// `API_KEY: Must be valid`); or, for a card number, digits inside longer numbers (an SVG
/// path's `143.457C77.2953 143.443`).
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

/// String methods or regular expressions on the answer's text.
fn string_cut(text: &str, python: bool) -> bool {
    let ops: &[&str] = if python {
        &[
            ".split(",
            ".partition(",
            ".rpartition(",
            ".find(",
            ".index(",
            ".startswith(",
            ".endswith(",
            ".splitlines(",
            "re.search(",
            "re.match(",
            "re.findall(",
            "re.sub(",
            "re.fullmatch(",
            ".replace(",
        ]
    } else {
        &[
            ".split(",
            ".match(",
            ".matchAll(",
            ".indexOf(",
            ".startsWith(",
            ".endsWith(",
            ".replace(",
            ".replaceAll(",
            ".substring(",
            "RegExp(",
            ".exec(",
        ]
    };
    ops.iter().any(|op| text.contains(op))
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
        assert_eq!(
            got,
            [
                ("beta.messages.create", "anthropic", 9),
                ("messages.create", "anthropic", 12)
            ]
        );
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
