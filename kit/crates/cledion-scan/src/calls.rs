//! Bindings the analyzer follows beyond an assignment, so that a client's calls are read where
//! an app's code usually puts them: a `with ... as` target (`async with ClaudeSDKClient(...) as
//! client:`), and a parameter typed with a client class the file imports
//! (`def run(client: ClaudeSDKClient)`).

use std::collections::HashMap;

use tree_sitter::Node;

use crate::syntax::{field, kids, text, unwrap};

/// `with X(...) as name:` (Python): the name, and the value it is given.
pub fn with_binding<'t>(n: Node<'t>) -> Option<(Node<'t>, Node<'t>)> {
    if n.kind() != "as_pattern" || n.parent()?.kind() != "with_item" {
        return None;
    }
    let value = *kids(n).first()?;
    let alias = field(n, "alias")?;
    let name = if alias.kind() == "as_pattern_target" {
        *kids(alias).first()?
    } else {
        alias
    };
    (name.kind() == "identifier").then_some((name, value))
}

/// A call on a parameter typed with a class the file imports (`client.query(...)` in
/// `def run(client: ClaudeSDKClient)`, or `client: openai.OpenAI`): the path of the same call
/// on a client made from that class. `imports` maps each local name to its path. Only a
/// parameter of the function the call is in, and only a chain of attributes after it.
pub fn typed_client(
    call: Node<'_>,
    src: &str,
    imports: &HashMap<String, String>,
) -> Option<String> {
    let f = field(call, "function")?;
    if !matches!(f.kind(), "attribute" | "member_expression") {
        return None;
    }
    let mut root = f;
    while let Some(o) = field(root, "object") {
        root = unwrap(o);
    }
    if root.kind() != "identifier" {
        return None;
    }
    let name = text(root, src);
    let class = parameter_class(call, name, src)?;
    let (first, inner) = match class.split_once('.') {
        Some((first, inner)) => (first, Some(inner)),
        None => (class.as_str(), None),
    };
    let module = imports.get(first)?;
    let callee: String = text(f, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let rest = callee.strip_prefix(name)?;
    let made = match inner {
        Some(inner) => format!("{module}.{inner}"),
        None => module.clone(),
    };
    Some(format!("{made}(){rest}"))
}

/// The one class the parameter `name` of the function `at` is in is typed with.
fn parameter_class(at: Node<'_>, name: &str, src: &str) -> Option<String> {
    let mut up = at.parent();
    let func = loop {
        let p = up?;
        if matches!(
            p.kind(),
            "function_definition"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "arrow_function"
                | "function_expression"
                | "function"
        ) {
            break p;
        }
        up = p.parent();
    };
    let params = field(func, "parameters")?;
    for p in kids(params) {
        let (n, ty) = match p.kind() {
            "typed_parameter" => (
                kids(p).into_iter().find(|k| k.kind() == "identifier"),
                field(p, "type"),
            ),
            "typed_default_parameter" => (field(p, "name"), field(p, "type")),
            "required_parameter" | "optional_parameter" => (field(p, "pattern"), field(p, "type")),
            _ => continue,
        };
        if let (Some(n), Some(ty)) = (n, ty) {
            if text(n, src) == name {
                return crate::analyze::class_of_annotation(text(ty, src));
            }
        }
    }
    None
}
