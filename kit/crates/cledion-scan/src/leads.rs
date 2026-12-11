//! Leads besides a catalog library's import: a read of a provider's key variable, and which
//! imports bring in types only, so make no lead of their own beside another import of their
//! library (the file's only imports of a library are its lead all the same).

use tree_sitter::Node;

use crate::catalog;
use crate::syntax::{field, fields, kids, plain_string, text};
use crate::walk::Lang;

/// A read of a provider's key variable (`OPENAI_API_KEY`): `os.environ["X"]`, `os.getenv("X")`,
/// `os.environ.get("X")` (or `environ` and `getenv` imported from `os`), `process.env.X` and
/// `process.env["X"]`. The library the variable belongs to, and whether the catalog prices it.
pub fn key_read(lang: Lang, n: Node<'_>, src: &str) -> Option<(&'static str, bool)> {
    let name = match n.kind() {
        "subscript" | "subscript_expression" => {
            let obj = field(n, "value").or_else(|| field(n, "object"))?;
            let idx = field(n, "subscript").or_else(|| field(n, "index"))?;
            if !matches!(text(obj, src), "os.environ" | "environ" | "process.env") {
                return None;
            }
            plain_string(idx, src)?
        }
        "call" => {
            let f = text(field(n, "function")?, src);
            if !matches!(f, "os.getenv" | "getenv" | "os.environ.get" | "environ.get") {
                return None;
            }
            let first = kids(field(n, "arguments")?)
                .into_iter()
                .find(|a| a.kind() != "keyword_argument" && a.kind() != "comment")?;
            plain_string(first, src)?
        }
        "member_expression" => {
            if text(field(n, "object")?, src) != "process.env" {
                return None;
            }
            text(field(n, "property")?, src).to_string()
        }
        _ => return None,
    };
    catalog::key_library(lang, &name)
}

/// Whether the import at `at` of `module` brings in types only, so it is a lead only when the
/// file imports its library nowhere else (`Analyzer::keep_held_leads`): a TypeScript
/// `import type` (or one whose every name is `type`), a module of types (`openai.types.chat`,
/// `from google.genai import types`, `.../types`), a Python import under `if TYPE_CHECKING:`, or
/// an import whose names are used, and used only, in type annotations. A `require`, a dynamic
/// `import()` and an import of no name are never for types only.
pub fn type_only(lang: Lang, module: &str, at: Node<'_>, src: &str) -> bool {
    if lang.is_python() {
        python_type_only(module, at, src)
    } else {
        js_type_only(module, at, src)
    }
}

fn python_type_only(module: &str, at: Node<'_>, src: &str) -> bool {
    if !matches!(at.kind(), "import_statement" | "import_from_statement") {
        return false;
    }
    if module.split('.').skip(1).any(|p| p == "types") || under_type_checking(at, src) {
        return true;
    }
    let Some(names) = python_names(module, at, src) else {
        return false;
    };
    if !names.is_empty() && names.iter().all(|(member, _)| member == "types") {
        return true;
    }
    let locals: Vec<&str> = names.iter().map(|(_, local)| local.as_str()).collect();
    only_in_annotations(&locals, at, src, true)
}

/// The names an import statement binds for `module`: each `(member, local)`. `None` for a
/// wildcard import, whose names cannot be told.
fn python_names(module: &str, at: Node<'_>, src: &str) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    if at.kind() == "import_statement" {
        for name in fields(at, "name") {
            match name.kind() {
                "dotted_name" if text(name, src) == module => {
                    let first = module.split('.').next().unwrap_or(module);
                    out.push((module.to_string(), first.to_string()));
                }
                "aliased_import" => {
                    if let (Some(m), Some(a)) = (field(name, "name"), field(name, "alias")) {
                        if text(m, src) == module {
                            out.push((module.to_string(), text(a, src).to_string()));
                        }
                    }
                }
                _ => {}
            }
        }
        return Some(out);
    }
    if kids(at).iter().any(|k| k.kind() == "wildcard_import") {
        return None;
    }
    let from = text(field(at, "module_name")?, src);
    for name in fields(at, "name") {
        let (member, local) = match name.kind() {
            "dotted_name" => (text(name, src), text(name, src)),
            "aliased_import" => match (field(name, "name"), field(name, "alias")) {
                (Some(m), Some(a)) => (text(m, src), text(a, src)),
                _ => continue,
            },
            _ => continue,
        };
        // The statement's lead is of its module, or of one member (`from google import genai`).
        if module == from || module == format!("{from}.{member}") {
            out.push((member.to_string(), local.to_string()));
        }
    }
    Some(out)
}

/// Inside the body of `if TYPE_CHECKING:` (or `typing.TYPE_CHECKING`), not its `else`.
fn under_type_checking(at: Node<'_>, src: &str) -> bool {
    let mut child = at;
    let mut up = at.parent();
    while let Some(p) = up {
        if p.kind() == "if_statement" {
            let checking = field(p, "condition").is_some_and(|c| {
                let name = match c.kind() {
                    "identifier" => Some(c),
                    "attribute" => field(c, "attribute"),
                    _ => None,
                };
                name.is_some_and(|n| text(n, src) == "TYPE_CHECKING")
            });
            if checking && field(p, "consequence").is_some_and(|b| holds(b, child)) {
                return true;
            }
        }
        child = p;
        up = p.parent();
    }
    false
}

fn js_type_only(module: &str, at: Node<'_>, src: &str) -> bool {
    if at.kind() != "import_statement" {
        return false;
    }
    if has_keyword(at, "type") {
        return true;
    }
    let skip = if module.starts_with('@') { 2 } else { 1 };
    if module.split('/').skip(skip).any(|p| p == "types") {
        return true;
    }
    let Some(clause) = kids(at).into_iter().find(|k| k.kind() == "import_clause") else {
        return false;
    };
    let mut locals: Vec<&str> = Vec::new();
    let mut every_name_typed = true;
    for part in kids(clause) {
        match part.kind() {
            "identifier" => {
                every_name_typed = false;
                locals.push(text(part, src));
            }
            "namespace_import" => {
                every_name_typed = false;
                if let Some(id) = kids(part).into_iter().find(|k| k.kind() == "identifier") {
                    locals.push(text(id, src));
                }
            }
            "named_imports" => {
                for spec in kids(part)
                    .into_iter()
                    .filter(|k| k.kind() == "import_specifier")
                {
                    every_name_typed &= has_keyword(spec, "type");
                    if let Some(local) = field(spec, "alias").or_else(|| field(spec, "name")) {
                        locals.push(text(local, src));
                    }
                }
            }
            _ => {}
        }
    }
    if locals.is_empty() {
        return false;
    }
    every_name_typed || only_in_annotations(&locals, at, src, false)
}

/// Whether `n` has the keyword `word` as a child of its own (`import type`, `{ type X }`).
fn has_keyword(n: Node<'_>, word: &str) -> bool {
    let mut cursor = n.walk();
    let found = n
        .children(&mut cursor)
        .any(|c| !c.is_named() && c.kind() == word);
    found
}

fn holds(outer: Node<'_>, inner: Node<'_>) -> bool {
    outer.start_byte() <= inner.start_byte() && inner.end_byte() <= outer.end_byte()
}

/// Whether the names `locals` (bound by the import at `at`) are used in the file, and every use
/// is in a type: a Python annotation, or a TypeScript type (a type name, `ns.Type`, `typeof x`).
/// An attribute or a property of the same name counts as a use, so a doubt keeps the lead.
fn only_in_annotations(locals: &[&str], at: Node<'_>, src: &str, python: bool) -> bool {
    let mut root = at;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut uses = 0usize;
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.id() == at.id() {
            continue;
        }
        let kind = n.kind();
        if matches!(
            kind,
            "identifier"
                | "type_identifier"
                | "property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) && locals.contains(&text(n, src))
        {
            uses += 1;
            let typed = if python {
                within(n, &["type"])
            } else {
                kind == "type_identifier" || within(n, &["nested_type_identifier", "type_query"])
            };
            if !typed {
                return false;
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    uses > 0
}

/// Whether one of `n`'s enclosing nodes is of one of `kinds`.
fn within(n: Node<'_>, kinds: &[&str]) -> bool {
    let mut up = n.parent();
    while let Some(p) = up {
        if kinds.contains(&p.kind()) {
            return true;
        }
        up = p.parent();
    }
    false
}
